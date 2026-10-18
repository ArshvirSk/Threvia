import pandas as pd

from mapreduce.relational import (attacker_sets, join_flows_with_intel,
                                  project_unique_pairs, select_flows)


def _flows():
    return [
        {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.9", "src_port": 4000, "dst_port": 80,
         "protocol": "TCP", "bytes_sent": 5000, "attack_type": "BENIGN",
         "timestamp": "2017-07-05T01:00:00"},
        {"src_ip": "10.0.0.9", "dst_ip": "10.0.0.2", "src_port": 4100, "dst_port": 22,
         "protocol": "TCP", "bytes_sent": 200, "attack_type": "PortScan",
         "timestamp": "2017-07-05T01:01:00"},
        {"src_ip": "10.0.0.3", "dst_ip": "10.0.0.4", "src_port": 4200, "dst_port": 53,
         "protocol": "UDP", "bytes_sent": 1500, "attack_type": "BENIGN",
         "timestamp": "2017-07-06T01:00:00"},
        {"src_ip": "10.0.0.5", "dst_ip": "10.0.0.6", "src_port": 4300, "dst_port": 443,
         "protocol": "TCP", "bytes_sent": 900, "attack_type": "BENIGN",
         "timestamp": "2017-07-06T01:02:00"},
        {"src_ip": "10.0.0.9", "dst_ip": "10.0.0.7", "src_port": 4400, "dst_port": 8080,
         "protocol": "TCP", "bytes_sent": 3000, "attack_type": "DoS",
         "timestamp": "2017-07-06T01:03:00"},
    ]


def _expected_join_rows(flows, intel):
    rows = []
    for flow in flows:
        if flow["src_ip"] in intel:
            rows.append((flow["src_ip"], flow["dst_ip"], flow["dst_port"],
                         flow["timestamp"], flow["src_ip"], "src"))
        if flow["dst_ip"] in intel:
            rows.append((flow["src_ip"], flow["dst_ip"], flow["dst_port"],
                         flow["timestamp"], flow["dst_ip"], "dst"))
    return sorted(rows)


def test_join_matches_pandas_and_python_equivalent():
    flows = _flows()
    intel = {"10.0.0.9"}
    result = join_flows_with_intel(flows, intel)

    got_rows = []
    for contact in result["contacts"]:
        # each summary counts multiple flows; reconstruct rows by flows count
        for _ in range(contact["flows"]):
            got_rows.append((
                contact["src_ip"], contact["dst_ip"], contact["dst_port"],
                None, contact["known_bad_ip"], contact["match_field"],
            ))

    # Compare as a multiset of (src, dst, port, match_side, known_bad_ip).
    expected_multiset = pd.Series([
        (flow["src_ip"], flow["dst_ip"], flow["dst_port"], side, ip)
        for flow in flows
        for side, ip in (("src", flow["src_ip"]), ("dst", flow["dst_ip"]))
        if ip in intel
    ]).value_counts().sort_index()
    actual_multiset = pd.Series([
        (src, dst, port, side, ip)
        for src, dst, port, _, ip, side in got_rows
    ]).value_counts().sort_index()

    pd.testing.assert_series_equal(expected_multiset, actual_multiset)
    assert result["matched_join_rows"] == int(expected_multiset.sum())
    assert result["unique_known_bad_ips"] == 1


def test_selection_matches_pandas_filter():
    flows = _flows()
    selected = select_flows(flows, ports=(22, 53, 80, 443), min_bytes=1000)
    frame = pd.DataFrame(flows)
    expected = frame[(frame["dst_port"].isin([22, 53, 80, 443]))
                     & (frame["bytes_sent"] > 1000)]
    got_keys = sorted((row["src_ip"], row["dst_ip"], row["dst_port"]) for row in selected)
    expected_keys = sorted(zip(expected["src_ip"], expected["dst_ip"], expected["dst_port"]))
    assert got_keys == expected_keys
    assert len(selected) == 2


def test_projection_eliminates_duplicate_pairs():
    pairs = project_unique_pairs([
        {"src_ip": "10.0.0.3", "dst_port": 53},
        {"src_ip": "10.0.0.3", "dst_port": 53},
        {"src_ip": "10.0.0.1", "dst_port": 80},
    ])
    keys = {(row["src_ip"], row["dst_port"]) for row in pairs}
    assert keys == {("10.0.0.3", 53), ("10.0.0.1", 80)}
    assert len(pairs) == 2


def test_set_operations_match_python_sets():
    flows = _flows()
    result = attacker_sets(flows, "2017-07-05", "2017-07-06")
    a = {f["src_ip"] for f in flows
         if f["timestamp"][:10] == "2017-07-05" and f["attack_type"] != "BENIGN"}
    b = {f["src_ip"] for f in flows
         if f["timestamp"][:10] == "2017-07-06" and f["attack_type"] != "BENIGN"}

    assert result["union"] == len(a | b)
    assert result["intersection"] == len(a & b)
    assert result["difference_b_minus_a"] == len(b - a)
    assert set(result["union_ips"]) == (a | b)
    assert set(result["difference_ips"]) == (b - a)
