import networkx as nx
import sys
import os

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from storage.db_client import DBClient

def build_graph(events, limit=500):
    """
    Builds a bipartite/multipartite graph from events.
    Nodes: IPs and Ports.
    Edges: SRC_IP -> DST_IP, DST_IP -> DST_PORT
    """
    G = nx.Graph()
    
    # We only take a subset to avoid huge graphs in UI
    for event in events[:limit]:
        src = event.get('src_ip')
        dst = event.get('dst_ip')
        port = str(event.get('dst_port'))
        is_attack = event.get('attack_type') != 'BENIGN'
        
        if not src or not dst:
            continue
            
        G.add_node(src, type='ip', is_attacker=is_attack)
        G.add_node(dst, type='ip', is_attacker=False)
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
    
    # assign community id to nodes
    comm_map = {}
    for i, comm in enumerate(communities):
        for node in comm:
            comm_map[node] = i
            
    nodes = []
    for node, data in G.nodes(data=True):
        nodes.append({
            "id": node, 
            "label": node, 
            "group": comm_map.get(node, 0),
            "type": data.get('type')
        })
        
    edges = [{"source": u, "target": v, "value": 1} for u, v in G.edges()]
    
    return {"nodes": nodes, "edges": edges, "communities_count": len(communities)}

if __name__ == "__main__":
    data = get_graph_data_for_ui()
    print(f"Graph created with {len(data['nodes'])} nodes and {len(data['edges'])} edges.")
    print(f"Detected {data['communities_count']} communities.")
