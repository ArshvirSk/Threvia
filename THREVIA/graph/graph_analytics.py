import networkx as nx
import sys
import os

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from storage.db_client import DBClient

def build_graph(events, limit=800):
    """
    Builds a bipartite/multipartite graph from events.
    Nodes: IPs and Ports. Edges: SRC_IP -> DST_IP, DST_IP -> DST_PORT

    IMPORTANT: events is sorted by timestamp, and attack events don't appear
    until well into the file (the same issue that broke the dashboard metrics
    earlier). A plain events[:limit] slice pulls almost entirely BENIGN
    traffic and silently excludes attacker IPs from the graph. Instead,
    include every attack event first (there are few), then fill the
    remaining budget with benign traffic for context.
    """
    G = nx.Graph()

    attack_events = [e for e in events if e.get('attack_type', 'BENIGN') != 'BENIGN']
    benign_events = [e for e in events if e.get('attack_type', 'BENIGN') == 'BENIGN']
    remaining = max(limit - len(attack_events), 0)
    selected = attack_events + benign_events[:remaining]

    for event in selected:
        src = event.get('src_ip')
        dst = event.get('dst_ip')
        port = str(event.get('dst_port'))
        is_attack = event.get('attack_type', 'BENIGN') != 'BENIGN'

        if not src or not dst:
            continue

        # Sticky is_attacker: once a node is flagged as an attacker from any
        # event, never let a later benign event from the same IP overwrite
        # that flag back to False (networkx's add_node overwrites attributes
        # on repeat calls with the same node id).
        src_existing = G.nodes[src].get('is_attacker', False) if G.has_node(src) else False
        G.add_node(src, type='ip', is_attacker=src_existing or is_attack)

        dst_existing = G.nodes[dst].get('is_attacker', False) if G.has_node(dst) else False
        G.add_node(dst, type='ip', is_attacker=dst_existing)

        G.add_node(port, type='port', is_attacker=False)

        G.add_edge(src, dst, weight=event.get('bytes_sent', 1))
        G.add_edge(dst, port, weight=1)

    return G

def detect_communities(G):
    """
    Detects communities in the graph to find coordinated attacks.
    Uses Louvain method if available, else simple connected components.
    """
    try:
        from networkx.algorithms.community import louvain_communities
        communities = louvain_communities(G)
        return list(communities)
    except Exception:
        return list(nx.connected_components(G))

def get_graph_data_for_ui():
    db = DBClient(use_mongo=False)
    events = db.get_all_events()
    G = build_graph(events)
    communities = detect_communities(G)

    comm_map = {}
    for i, comm in enumerate(communities):
        for node in comm:
            comm_map[node] = i

    nodes = []
    attacker_count = 0
    host_count = 0
    port_count = 0
    for node, data in G.nodes(data=True):
        node_type = data.get('type')
        is_attacker = data.get('is_attacker', False)

        if node_type == 'port':
            role = 'port'
            port_count += 1
        elif is_attacker:
            role = 'attacker'
            attacker_count += 1
        else:
            role = 'host'
            host_count += 1

        nodes.append({
            "id": node,
            "label": node,
            "group": comm_map.get(node, 0),
            "type": node_type,
            "role": role
        })

    edges = [{"source": u, "target": v, "value": 1} for u, v in G.edges()]

    return {
        "nodes": nodes,
        "edges": edges,
        "communities_count": len(communities),
        "attacker_count": attacker_count,
        "host_count": host_count,
        "port_count": port_count
    }

if __name__ == "__main__":
    data = get_graph_data_for_ui()
    print(f"Graph created with {len(data['nodes'])} nodes and {len(data['edges'])} edges.")
    print(f"Detected {data['communities_count']} communities.")
