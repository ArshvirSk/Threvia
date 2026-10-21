"""Configuration for the learned risk score.

Everything is a dataclass so a run's exact parameters can be stamped into
artifacts/risk/metrics.json and compared later.
"""
from __future__ import annotations

from dataclasses import dataclass, field

# Attack vocabulary produced by convert_cicids.py. BENIGN is not a class here.
ATTACK_TYPES = [
    "DoS",
    "DDoS",
    "PortScan",
    "BruteForce",
    "WebAttack",
    "Botnet",
    "Infiltration",
]

KILL_CHAIN_STATES = ["Normal", "Recon", "Compromise", "Impact"]

# Plain label-to-stage rule (not a sequence model). Severity ordering is used
# to collapse several labels in one window to the furthest stage reached.
ATTACK_TO_STATE = {
    "PortScan": "Recon",
    "BruteForce": "Recon",
    "Botnet": "Compromise",
    "WebAttack": "Compromise",
    "Infiltration": "Compromise",
    "DoS": "Impact",
    "DDoS": "Impact",
}
STATE_SEVERITY = {state: i for i, state in enumerate(KILL_CHAIN_STATES)}


@dataclass(frozen=True)
class RiskConfig:
    window_minutes: int = 5
    # Graph structure is refreshed hourly. A window uses the snapshot taken at
    # or before its start, so features can never see flows from the same window.
    snapshot_minutes: int = 60
    dgim_window_windows: int = 12
    max_hops: int = 3
    betweenness_sample: int = 60
    kmeans_k: int = 4
    k_values: tuple = (5, 10, 20)
    seed: int = 42

    # Temporal split: never random. Mon-Wed fit the model, Thursday selects,
    # Friday is the untouched test day.
    train_days: tuple = ("2017-07-03", "2017-07-04", "2017-07-05")
    val_days: tuple = ("2017-07-06",)
    test_days: tuple = ("2017-07-07",)

    sample_frac: float = 1.0

    def as_dict(self) -> dict:
        return {
            "window_minutes": self.window_minutes,
            "snapshot_minutes": self.snapshot_minutes,
            "dgim_window_windows": self.dgim_window_windows,
            "max_hops": self.max_hops,
            "betweenness_sample": self.betweenness_sample,
            "kmeans_k": self.kmeans_k,
            "k_values": list(self.k_values),
            "seed": self.seed,
            "train_days": list(self.train_days),
            "val_days": list(self.val_days),
            "test_days": list(self.test_days),
            "sample_frac": self.sample_frac,
        }
