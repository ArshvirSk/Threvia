import networkx as nx
import sys
import os
from collections import Counter

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from storage.db_client import DBClient


def build_graph(events, limit=10000):
    """
    Builds a DIRECTED attacker/host communication graph: IP -> IP only.

    Ports are deliberately NOT modeled as graph nodes. A handful of common
    ports (80, 443, 53, ...) get contacted by nearly every host, so
    including them as nodes turns the force layout into a few giant port
    hairballs that visually bury the actual attacker-host story. Port
    activity is surfaced separately as a ranked list (see top_ports below)
    instead of forcing it into the node-link diagram.

    Directed (not undirected) so src -> dst communication direction is a
    real graph property the frontend can draw as an arrow, not something
    implied by insertion order.
    """
    G = nx.DiGraph()

    attack_events = [e for e in events if e.get('attack_type', 'BENIGN') != 'BENIGN']
    benign_events = [e for e in events if e.get('attack_type', 'BENIGN') == 'BENIGN']
    remaining = max(limit - len(attack_events), 0)
    selected = attack_events + benign_events[:remaining]

    port_counter = Counter()

    for event in selected:
        src = event.get('src_ip')
        dst = event.get('dst_ip')
        port = event.get('dst_port')
        is_attack = event.get('attack_type', 'BENIGN') != 'BENIGN'

        if not src or not dst:
            continue

        if port is not None:
            port_counter[str(port)] += 1

        src_existing = G.nodes[src].get('is_attacker', False) if G.has_node(src) else False
        G.add_node(src, is_attacker=src_existing or is_attack)

        dst_existing = G.nodes[dst].get('is_attacker', False) if G.has_node(dst) else False
        G.add_node(dst, is_attacker=dst_existing)

        if G.has_edge(src, dst):
            G[src][dst]['weight'] += event.get('bytes_sent', 1)
            G[src][dst]['count'] += 1
        else:
            G.add_edge(src, dst, weight=event.get('bytes_sent', 1), count=1)

    return G, port_counter


def detect_communities(G):
    """
    Community detection runs on the undirected projection -- Louvain
    doesn't operate on directed graphs, and "who talks to whom" as an
    undirected relationship is what we want for grouping coordinated
    activity anyway.
    """
    try:
        from networkx.algorithms.community import louvain_communities
        communities = louvain_communities(G.to_undirected())
        return list(communities)
    except Exception:
        return list(nx.weakly_connected_components(G))


def get_graph_data_for_ui():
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

        nodes.append({
            "id": node,
            "label": node,
            "group": comm_map.get(node, 0),
            "role": role,
            "connections": G.degree(node)
        })
        
        if G.degree(node) > max_degree:
            max_degree = G.degree(node)
            highest_node = node

    edges = [
        {"source": u, "target": v, "value": d.get('count', 1), "bytes": d.get('weight', 0)}
        for u, v, d in G.edges(data=True)
    ]

    top_ports = [{"port": p, "count": c} for p, c in port_counter.most_common(8)]

    return {
        "nodes": nodes,
        "edges": edges,
        "communities_count": len(communities),
        "attacker_count": attacker_count,
        "host_count": host_count,
        "highest_node": highest_node,
        "top_ports": top_ports
    }


if __name__ == "__main__":
    data = get_graph_data_for_ui()
    print(f"Graph created with {len(data['nodes'])} nodes and {len(data['edges'])} edges.")
    print(f"Detected {data['communities_count']} communities.")
