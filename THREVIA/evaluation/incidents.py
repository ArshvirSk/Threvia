"""Severity tiers and incident grouping for DGIM alerts.

Severity is relative to each host's own positive attack-rate distribution:
critical when the host is Bloom-flagged, high at its P99, medium at its P90,
and low below that. This replaces the old rule that labelled every alert
MEDIUM because all of them sat just above threshold 10.

Incidents merge alerts from the same source/community that are at most 15
minutes apart. The stage is a plain label-to-stage rule, not the removed Markov
next-state prediction.
"""
from __future__ import annotations

from collections import Counter, defaultdict

import numpy as np

from common.io_utils import write_artifact
from evaluation.common import SPIKE_THRESHOLD, WINDOW_MINUTES, load_events
from risk.config import ATTACK_TO_STATE, STATE_SEVERITY

SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
INCIDENT_GAP_MINUTES = 3 * WINDOW_MINUTES


def host_baselines(events: list[dict]) -> dict:
    rates = defaultdict(list)
    known_bad = {}
    for event in events:
        host = event.get("src_ip")
        if not host:
            continue
        value = float(event.get("attack_rate") or 0.0)
        if value > 0:
            rates[host].append(value)
        known_bad[host] = bool(event.get("is_known_bad", False))
    out = {}
    for host, values in rates.items():
        out[host] = {
            "p90": float(np.quantile(values, 0.90)) if values else 0.0,
            "p99": float(np.quantile(values, 0.99)) if values else 0.0,
            "known_bad": known_bad.get(host, False),
            "samples": len(values),
        }
    return out


def severity_for(rate: float, baseline: dict | None,
                 global_p90: float, global_p99: float) -> str:
    """Host-relative tier plus an absolute alert-peak percentile.

    Alerts fire on the rising edge at ~threshold, so a pure host-P99 rule on
    the crossing rate puts every alert in the same tier. Severity is therefore
    based on the burst's peak rate: global P99 = CRITICAL when Bloom-flagged,
    global P90 = HIGH, host P90 = MEDIUM, otherwise LOW. All thresholds are
    computed from the current event stream and stored in the artifact.
    """
    if not baseline:
        return "LOW"
    known_bad = bool(baseline.get("known_bad"))
    host_p90 = baseline.get("p90", float("inf"))
    if known_bad and rate >= global_p99:
        return "CRITICAL"
    if rate >= global_p90:
        return "HIGH"
    if rate >= host_p90:
        return "MEDIUM"
    return "LOW"


def build_alerts(events: list[dict], threshold: float,
                 communities: dict | None = None) -> list[dict]:
    """Rising-edge alerts whose severity uses the burst peak, not the trigger."""
    communities = communities or {}
    baselines = host_baselines(events)
    sorted_events = sorted(events, key=lambda row: row.get("timestamp", ""))
    alerts, was_above, open_burst = [], {}, {}
    for event in sorted_events:
        rate = event.get("attack_rate")
        if rate is None:
            continue
        host = event.get("src_ip")
        rate = float(rate)
        above = rate > float(threshold)
        if above and not was_above.get(host, False):
            baseline = baselines.get(host)
            alert = {
                "src_ip": host,
                "ip": host,
                "dst_ip": event.get("dst_ip"),
                "community": communities.get(host),
                "rate": rate,
                "trigger_rate": rate,
                "time": event.get("timestamp"),
                "attack_type": event.get("attack_type", "BENIGN"),
                "is_known_bad": bool(event.get("is_known_bad", False)),
                "host_p90": round(float(baseline["p90"]), 2) if baseline else None,
                "host_p99": round(float(baseline["p99"]), 2) if baseline else None,
            }
            alerts.append(alert)
            open_burst[host] = alert
        if above and host in open_burst:
            open_burst[host]["rate"] = max(open_burst[host]["rate"], rate)
        if not above and host in open_burst:
            open_burst.pop(host, None)
        was_above[host] = above

    peaks = [alert["rate"] for alert in alerts]
    global_p90 = float(np.quantile(peaks, 0.90)) if peaks else 0.0
    global_p99 = float(np.quantile(peaks, 0.99)) if peaks else 0.0
    for alert in alerts:
        baseline = baselines.get(alert["src_ip"])
        alert["rate"] = round(float(alert["rate"]), 2)
        alert["trigger_rate"] = round(float(alert["trigger_rate"]), 2)
        alert["severity"] = severity_for(
            float(alert["rate"]), baseline, global_p90, global_p99
        )
        alert["message"] = (
            f"Attack burst peak {alert['rate']:.1f} from {alert['src_ip']}"
            + (f" [{alert['attack_type']}]" if alert["attack_type"] != "BENIGN" else "")
        )
    return alerts


def _stage(attack_types) -> str:
    stages = [ATTACK_TO_STATE.get(name, "Normal") for name in attack_types]
    return max(stages, key=lambda stage: STATE_SEVERITY.get(stage, 0)) if stages else "Normal"


def _minutes_between(start: str, end: str) -> float:
    from datetime import datetime

    try:
        return (datetime.fromisoformat(end) - datetime.fromisoformat(start)).total_seconds() / 60
    except (TypeError, ValueError):
        return 0.0


def group_incidents(alerts: list[dict],
                    gap_minutes: int = INCIDENT_GAP_MINUTES) -> list[dict]:
    """Merge alerts that share a source, a community, or are within the gap.

    An alert joins every still-open incident whose last alert is at most
    ``gap_minutes`` earlier and that has the same source IP or a shared
    non-null community. Two such incidents are therefore merged into one, so
    a coordinated burst from several hosts in one community is a single
    incident rather than one card per source.
    """
    ordered = sorted(alerts, key=lambda row: row.get("time", ""))
    groups: list[dict] = []
    for alert in ordered:
        source = alert.get("src_ip")
        community = alert.get("community")
        still_open = [group for group in groups
                      if _minutes_between(group["end"], alert.get("time", "")) <= gap_minutes]
        matches = [
            group for group in still_open
            if group["source"] == source
            or (community is not None and community in group["communities"])
        ]
        if matches:
            base = matches[0]
            for extra in matches[1:]:
                base["alerts"].extend(extra["alerts"])
                base["sources"].update(extra["sources"])
                base["communities"].update(extra["communities"])
                groups.remove(extra)
            base["alerts"].append(alert)
            base["sources"].add(source)
            if community is not None:
                base["communities"].add(community)
        else:
            base = {
                "source": source,
                "sources": {source},
                "community": community,
                "communities": {community} if community is not None else set(),
                "start": alert.get("time"),
                "end": alert.get("time"),
                "alerts": [],
            }
            base["alerts"].append(alert)
            groups.append(base)
        base["end"] = alert.get("time")

    incidents = []
    for index, group in enumerate(groups, start=1):
        members = group["alerts"]
        attack_types = sorted({row.get("attack_type", "BENIGN") for row in members
                               if row.get("attack_type", "BENIGN") != "BENIGN"})
        peak = max(members, key=lambda row: row.get("rate", 0))
        severity = max((row.get("severity", "LOW") for row in members),
                       key=lambda value: SEVERITY_RANK.get(value, 0))
        communities = sorted(group["communities"])
        incidents.append({
            "id": f"INC-{index:03d}",
            "source": group["source"],
            "sources": sorted(group["sources"]),
            "community": communities[0] if len(communities) == 1 else None,
            "communities": communities,
            "start": group["start"],
            "end": group["end"],
            "duration_minutes": round(_minutes_between(group["start"], group["end"]), 2),
            "hosts": sorted({row.get("src_ip") for row in members}
                            | {row.get("dst_ip") for row in members if row.get("dst_ip")}),
            "attack_types": attack_types,
            "alert_count": len(members),
            "peak_rate": peak.get("rate"),
            "max_severity": severity,
            "stage": _stage(attack_types),
            "alerts": members,
        })
    incidents.sort(key=lambda row: SEVERITY_RANK.get(row["max_severity"], 0), reverse=True)
    return incidents


def summarize(alerts: list[dict], incidents: list[dict]) -> dict:
    counts = Counter(row.get("severity", "LOW") for row in alerts)
    return {
        "alerts": len(alerts),
        "incidents": len(incidents),
        "compression": round(len(alerts) / len(incidents), 2) if incidents else None,
        "severity_counts": {tier: int(counts.get(tier, 0))
                            for tier in ("CRITICAL", "HIGH", "MEDIUM", "LOW")},
    }


def run(events: list[dict] | None = None, threshold: float = SPIKE_THRESHOLD,
        communities: dict | None = None) -> dict:
    events = events or load_events()
    alerts = build_alerts(events, threshold, communities)
    incidents = group_incidents(alerts)
    return {
        "threshold": threshold,
        "gap_minutes": INCIDENT_GAP_MINUTES,
        "grouping": "merged when alerts share a source IP or a non-null community and are <= 15 minutes apart",
        "severity_rule": "burst peak: critical = Bloom-flagged and >= global alert P99; high = >= global alert P90; medium = >= host P90; otherwise low",
        "severity_thresholds": {
            "global_alert_p90": round(float(np.quantile([a['rate'] for a in alerts], 0.90)), 2) if alerts else None,
            "global_alert_p99": round(float(np.quantile([a['rate'] for a in alerts], 0.99)), 2) if alerts else None,
        },
        "summary": summarize(alerts, incidents),
        "incidents": incidents,
    }


def write(events: list[dict] | None = None, communities: dict | None = None) -> dict:
    payload = run(events, communities=communities)
    write_artifact("eval/incidents.json", payload,
                   generator="evaluation.incidents",
                   params={"threshold": payload["threshold"],
                           "gap_minutes": payload["gap_minutes"]},
                   rows=len(payload["incidents"]))
    return payload


if __name__ == "__main__":
    payload = write()
    print(payload["summary"])
