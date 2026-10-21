import numpy as np

from recommender.evaluate import (hit_rate_at_k, map_at_k, summarize)
from recommender.matrix import build_matrix, observed_types


def test_hit_rate_counts_hosts_with_any_hit():
    observed = {"a": {"DoS", "DDoS"}, "b": {"PortScan"}, "c": set()}
    recommended = {
        "a": [("DoS", 1.0), ("Botnet", 0.5), ("WebAttack", 0.2)],
        "b": [("DoS", 1.0), ("DDoS", 0.5), ("Botnet", 0.2)],
    }
    assert hit_rate_at_k(observed, recommended, 3) == 0.5
    assert hit_rate_at_k(observed, recommended, 1) == 0.5


def test_map_at_k_matches_hand_calculation():
    observed = {"a": {"DoS", "DDoS"}}
    recommended = {"a": [("DoS", 1.0), ("PortScan", 0.5), ("DDoS", 0.2)]}
    # precision at hits: 1/1 then 2/3 -> average / min(2,3)
    expected = (1.0 + 2 / 3) / 2
    assert abs(map_at_k(observed, recommended, 3) - round(expected, 4)) < 1e-9


def test_summarize_reports_hosts_without_recommendation():
    observed = {"a": {"DoS"}, "b": {"PortScan"}}
    recommended = {"a": [("DoS", 1.0)]}
    result = summarize(observed, recommended, 3)
    assert result["hosts_with_observed_types"] == 2
    assert result["hosts_evaluated"] == 1
    assert result["hosts_without_recommendation"] == 1


def _events():
    return [
        {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.50", "attack_type": "DoS",
         "timestamp": "2017-07-03T01:00:00"},
        {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.50", "attack_type": "DoS",
         "timestamp": "2017-07-03T01:01:00"},
        {"src_ip": "10.0.0.2", "dst_ip": "10.0.0.50", "attack_type": "Botnet",
         "timestamp": "2017-07-03T01:02:00"},
        {"src_ip": "10.0.0.3", "dst_ip": "10.0.0.4", "attack_type": "BENIGN",
         "timestamp": "2017-07-03T01:03:00"},
        {"src_ip": "10.0.0.5", "dst_ip": "10.0.0.6", "attack_type": "DoS",
         "timestamp": "2017-07-04T01:00:00"},
    ]


def test_destination_matrix_counts_only_attack_destinations():
    hosts, types, values, raw = build_matrix(_events(), ["2017-07-03"], role="dest")
    assert hosts == ["10.0.0.50"]
    assert types[0] == "DoS"
    do_index, bot_index = types.index("DoS"), types.index("Botnet")
    assert raw[0, do_index] == 2
    assert raw[0, bot_index] == 1
    assert abs(values[0, do_index] - np.log1p(2)) < 1e-12


def test_involved_matrix_includes_attackers_and_victims():
    hosts, types, values, raw = build_matrix(_events(), ["2017-07-03"], role="involved")
    assert set(hosts) == {"10.0.0.1", "10.0.0.2", "10.0.0.50"}
    assert raw[hosts.index("10.0.0.1"), types.index("DoS")] == 2
    assert raw[hosts.index("10.0.0.50"), types.index("Botnet")] == 1


def test_observed_types_filters_by_day():
    observed = observed_types(_events(), ["2017-07-04"], role="dest")
    assert observed == {"10.0.0.6": {"DoS"}}
