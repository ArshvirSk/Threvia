import networkx as nx
import sys
import os
from collections import Counter

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from storage.db_client import DBClient

_GRAPH_CACHE = None


def get_node_category(ip, is_attacker=False):
    if is_attacker:
        if ip == '172.16.0.1':
            return 'External Attacker (Kali)'
        if ip == '205.174.165.73':
            return 'C2 Server'
        return 'Malicious / Attacker'
    if ip == '192.168.10.3':
        return 'DNS Server'
    if ip == '192.168.10.1':
        return 'Default Gateway'
    if ip == '192.168.10.50':
        return 'Web Server (Ubuntu)'
    if ip == '192.168.10.51':
        return 'Secondary Server'
    if ip in {'192.168.10.5', '192.168.10.8', '192.168.10.9', '192.168.10.14', '192.168.10.15'}:
        return 'Infected / Botnet Host'
    if ip.startswith('192.168.10.'):
        return 'Internal Workstation'
    return 'External Cloud / Service'


def build_graph(events, max_benign_edges=180):
    """
    Builds a realistic, DIRECTED communication topology graph:
    1. Preserves all malicious / attack communications (DoS, Botnet, Infiltration).
    2. Includes prominent benign enterprise communication channels (DNS, Gateway,
       internal subnet communications, active external servers).
    3. Prevents single-port hairballs while retaining accurate port distributions.
    """
    G = nx.DiGraph()
    port_counter = Counter()

    # 1. Capture all attack interactions
    for event in events:
        is_attack = event.get('attack_type', 'BENIGN') != 'BENIGN'
        if not is_attack:
            continue
        src = event.get('src_ip')
        dst = event.get('dst_ip')
        port = event.get('dst_port')
        if not src or not dst:
            continue
        if port is not None:
            port_counter[str(port)] += 1

        G.add_node(src, is_attacker=True)
        dst_existing = G.nodes[dst].get('is_attacker', False) if G.has_node(dst) else False
        G.add_node(dst, is_attacker=dst_existing)

        if G.has_edge(src, dst):
            G[src][dst]['count'] += 1
            G[src][dst]['weight'] += event.get('bytes_sent', 1)
            G[src][dst]['has_attack'] = True
        else:
            G.add_edge(src, dst, count=1, weight=event.get('bytes_sent', 1), has_attack=True)

    # 2. Aggregate benign interactions by channel
    benign_counts = Counter()
    benign_bytes = Counter()
    for event in events:
        if event.get('attack_type', 'BENIGN') != 'BENIGN':
            continue
        src = event.get('src_ip')
        dst = event.get('dst_ip')
        port = event.get('dst_port')
        if not src or not dst:
            continue
        if port is not None:
            port_counter[str(port)] += 1
        pair = (src, dst)
        benign_counts[pair] += 1
        benign_bytes[pair] += event.get('bytes_sent', 1)

    # 3. Add top communicating benign pairs
    for (src, dst), count in benign_counts.most_common(max_benign_edges):
        src_is_att = G.nodes[src].get('is_attacker', False) if G.has_node(src) else False
        dst_is_att = G.nodes[dst].get('is_attacker', False) if G.has_node(dst) else False
        G.add_node(src, is_attacker=src_is_att)
        G.add_node(dst, is_attacker=dst_is_att)

        if G.has_edge(src, dst):
            G[src][dst]['count'] += count
            G[src][dst]['weight'] += benign_bytes[(src, dst)]
        else:
            G.add_edge(src, dst, count=count, weight=benign_bytes[(src, dst)], has_attack=False)

    return G, port_counter


def detect_communities(G):
    """
    Community detection runs on the undirected projection using Louvain modularity.
    """
    try:
        from networkx.algorithms.community import louvain_communities
        communities = louvain_communities(G.to_undirected(), seed=42)
        return list(communities)
    except Exception:
        return list(nx.weakly_connected_components(G))


def get_graph_data_for_ui(force_refresh=False):
    global _GRAPH_CACHE
    if _GRAPH_CACHE is not None and not force_refresh:
        return _GRAPH_CACHE

    db = DBClient(use_mongo=False)
    events = db.get_all_events()
    G, port_counter = build_graph(events)
    communities = detect_communities(G)

    comm_map = {}
    for i, comm in enumerate(communities):
        for node in comm:
            comm_map[node] = i

    nodes = []
    attacker_count = 0
    host_count = 0

    highest_node = None
    max_degree = -1

    for node, data in G.nodes(data=True):
        is_attacker = data.get('is_attacker', False)
        role = 'attacker' if is_attacker else 'host'
        if is_attacker:
            attacker_count += 1
        else:
            host_count += 1

        deg = G.degree(node)
        category = get_node_category(node, is_attacker)

        nodes.append({
            "id": node,
            "label": node,
            "group": comm_map.get(node, 0),
            "role": role,
            "category": category,
            "connections": deg
        })

        if deg > max_degree:
            max_degree = deg
            highest_node = node

    edges = [
        {
            "source": u,
            "target": v,
            "value": d.get('count', 1),
            "bytes": d.get('weight', 0),
            "has_attack": d.get('has_attack', False)
        }
        for u, v, d in G.edges(data=True)
    ]

    top_ports = [{"port": p, "count": c} for p, c in port_counter.most_common(8)]

    result = {
        "nodes": nodes,
        "edges": edges,
        "communities_count": len(communities),
        "attacker_count": attacker_count,
        "host_count": host_count,
        "highest_node": highest_node,
        "top_ports": top_ports
    }
    _GRAPH_CACHE = result
    return result


if __name__ == "__main__":
    data = get_graph_data_for_ui()
    print(f"Graph created with {len(data['nodes'])} nodes and {len(data['edges'])} edges.")
    print(f"Detected {data['communities_count']} communities.")
    print(f"Attackers: {data['attacker_count']}, Hosts: {data['host_count']}")
