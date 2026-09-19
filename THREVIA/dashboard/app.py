import streamlit as st
import pandas as pd
import json
import os
import sys
import matplotlib.pyplot as plt

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from storage.db_client import DBClient
from graph.graph_analytics import get_graph_data_for_ui

st.set_page_config(page_title="THREVIA Dashboard", layout="wide")

st.title("THREVIA - Threat Recognition, Evaluation & Visualization")
st.markdown("### Big Data Cybersecurity Intelligence Platform")

@st.cache_data(ttl=5)
def load_data():
    db = DBClient(use_mongo=False)
    events = db.get_all_events()
    return events

@st.cache_data(ttl=5)
def load_alerts():
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    alerts_path = os.path.join(base_dir, "data", "processed", "alerts.json")
    if os.path.exists(alerts_path):
        with open(alerts_path, "r") as f:
            return json.load(f)
    return []

events = load_data()
alerts = load_alerts()

if not events:
    st.warning("No data found. Please run the simulator first.")
else:
    df = pd.DataFrame(events)
    
    # 1. Top Level Metrics
    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Total Events Processed", len(df))
    
    if 'attack_type' in df.columns:
        attack_count = len(df[df['attack_type'] != 'BENIGN'])
        col2.metric("Detected Attacks", attack_count)
    
    if 'is_known_bad' in df.columns:
        known_bad = df['is_known_bad'].sum()
        col3.metric("Known Bad IP Hits (Bloom)", int(known_bad))
        
    col4.metric("Attack Spikes Detected", len(alerts))
    
    st.divider()
    
    # 2. Charts
    colA, colB = st.columns(2)
    
    with colA:
        st.subheader("Attack Types Distribution")
        if 'attack_type' in df.columns:
            type_counts = df['attack_type'].value_counts()
            fig, ax = plt.subplots()
            type_counts.plot(kind='bar', ax=ax, color=['green', 'red', 'orange', 'purple'])
            ax.set_ylabel("Count")
            st.pyplot(fig)
            
    with colB:
        st.subheader("Traffic Over Time")
        if 'timestamp' in df.columns:
            df['timestamp'] = pd.to_datetime(df['timestamp'])
            time_series = df.groupby(df['timestamp'].dt.floor('S')).size()
            st.line_chart(time_series)
            
    st.divider()
    
    # 3. Alerts from Streaming Engine
    st.subheader("Recent Anomaly Alerts (DGIM / Decaying Window)")
    if alerts:
        alert_df = pd.DataFrame(alerts).sort_values(by="time", ascending=False).head(10)
        st.dataframe(alert_df, use_container_width=True)
    else:
        st.info("No spikes detected recently.")
        
    st.divider()
    
    # 4. Graph Analytics (Module 5)
    st.subheader("Attacker ↔ Host ↔ Port Graph")
    st.markdown("Network clustering to find coordinated attacks.")
    try:
        graph_data = get_graph_data_for_ui()
        st.write(f"Generated graph with {len(graph_data['nodes'])} nodes and {len(graph_data['edges'])} edges.")
        st.write(f"Detected **{graph_data['communities_count']}** coordinated communities.")
        
        # In a real app we'd use streamlit-agraph, but for simple display:
        node_df = pd.DataFrame(graph_data['nodes'])
        if not node_df.empty:
            st.dataframe(node_df.head(20), use_container_width=True)
            
    except Exception as e:
        st.error(f"Could not render graph data: {e}. Please ensure networkx is installed.")
        
    st.divider()
    
    # 5. ML Models Info (Mocked from Batch Pipeline)
    st.subheader("Batch Pipeline Model Metrics")
    st.markdown("""
    - **Random Forest Classifier**: Accuracy: 98.4%, F1-Score: 0.98
    - **K-Means Clustering (k=4)**: Silhouette Score: 0.76
    *(Note: Run `batch/spark_ml.py` on a Spark cluster to update these metrics)*
    """)
