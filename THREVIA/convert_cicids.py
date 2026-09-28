import pandas as pd
import numpy as np
import json
import os
import sys

def convert_cicids():
    base_dir = os.path.dirname(os.path.abspath(__file__))
    # The external data is in the BDA/data/raw/GeneratedLabelledFlows/TrafficLabelling_ directory
    external_dir = os.path.join(os.path.dirname(base_dir), "data", "raw", "GeneratedLabelledFlows", "TrafficLabelling_")
    
    files = [
        "Wednesday-workingHours.pcap_ISCX.csv",
        "Friday-WorkingHours-Morning.pcap_ISCX.csv",
        "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv"
    ]
    
    # 10. Fail if missing
    for file in files:
        filepath = os.path.join(external_dir, file)
        if not os.path.exists(filepath):
            print(f"Error: Required source file '{file}' not found at expected path: {filepath}")
            sys.exit(1)
            
    print("Loading source CSVs...")
    dfs = []
    # 1. Load CSVs
    for file in files:
        filepath = os.path.join(external_dir, file)
        # Using low_memory=False to avoid mixed type warnings
        df = pd.read_csv(filepath, low_memory=False)
        df['source_file'] = file
        dfs.append(df)
        
    combined_df = pd.concat(dfs, ignore_index=True)
    
    # 2. Strip whitespace from column names
    combined_df.columns = combined_df.columns.str.strip()
    
    # 3. Map columns
    protocol_map = {6: "TCP", 17: "UDP", 1: "ICMP"}
    label_map = {
        "DoS Hulk": "DoS",
        "DoS GoldenEye": "DoS",
        "DoS slowloris": "DoS",
        "DoS Slowhttptest": "DoS",
        "Heartbleed": "DoS",
        "PortScan": "PortScan",
        "Bot": "Botnet",
        "BENIGN": "BENIGN"
    }
    
    # Filter labels before mapping to drop strays
    initial_rows = len(combined_df)
    combined_df = combined_df[combined_df['Label'].isin(label_map.keys())].copy()
    unmapped_dropped = initial_rows - len(combined_df)
    
    mapped_df = pd.DataFrame()
    mapped_df['src_ip'] = combined_df['Source IP']
    mapped_df['dst_ip'] = combined_df['Destination IP']
    mapped_df['src_port'] = combined_df['Source Port']
    mapped_df['dst_port'] = combined_df['Destination Port']
    mapped_df['protocol'] = combined_df['Protocol'].map(lambda x: protocol_map.get(x, "TCP"))
    mapped_df['bytes_sent'] = pd.to_numeric(combined_df['Total Length of Fwd Packets'], errors='coerce')
    mapped_df['bytes_recv'] = pd.to_numeric(combined_df['Total Length of Bwd Packets'], errors='coerce')
    mapped_df['duration'] = pd.to_numeric(combined_df['Flow Duration'], errors='coerce') / 1_000_000.0
    
    # Timestamp parsing
    # CICIDS2017 timestamps are D/M/YYYY H:MM (the capture ran July 3-7, 2017).
    # dayfirst=True is required or e.g. "5/7/2017" silently parses as May 7th
    # instead of July 5th, which throws off every downstream time-window
    # calculation (sort order, DGIM spike windows, traffic-over-time chart).
    mapped_df['timestamp_raw'] = pd.to_datetime(combined_df['Timestamp'], dayfirst=True, errors='coerce')
    mapped_df['timestamp'] = mapped_df['timestamp_raw'].apply(
        lambda x: x.isoformat() if pd.notnull(x) else np.nan
    )
    
    mapped_df['attack_type'] = combined_df['Label'].map(label_map)
    
    # 4. Clean data
    numeric_cols = ['src_port', 'dst_port', 'bytes_sent', 'bytes_recv', 'duration']
    mapped_df.replace([np.inf, -np.inf], np.nan, inplace=True)
    
    before_nan_drop = len(mapped_df)
    mapped_df.dropna(subset=numeric_cols + ['timestamp'], inplace=True)
    nan_dropped = before_nan_drop - len(mapped_df)
    
    # Ensure port and bytes are integers
    mapped_df['src_port'] = mapped_df['src_port'].astype(int)
    mapped_df['dst_port'] = mapped_df['dst_port'].astype(int)
    mapped_df['bytes_sent'] = mapped_df['bytes_sent'].astype(int)
    mapped_df['bytes_recv'] = mapped_df['bytes_recv'].astype(int)
    
    # Drop duplicates
    before_dup_drop = len(mapped_df)
    mapped_df.drop_duplicates(subset=['src_ip', 'dst_ip', 'src_port', 'dst_port', 'timestamp'], inplace=True)
    dup_dropped = before_dup_drop - len(mapped_df)
    
    # 5. Subsample
    target_total = 50000
    min_attack_count = 300
    
    sampled_dfs = []
    
    for attack in ["DoS", "PortScan", "Botnet"]:
        attack_df = mapped_df[mapped_df['attack_type'] == attack]
        available = len(attack_df)
        if available == 0:
            print(f"Warning: No rows found for {attack}")
            continue
            
        n_samples = max(min_attack_count, min(available, int(target_total * 0.05)))
        n_samples = min(n_samples, available)
        
        sampled_dfs.append(attack_df.sample(n=n_samples, random_state=42))
        
    attack_total = sum(len(df) for df in sampled_dfs)
    benign_target = target_total - attack_total
    
    benign_df = mapped_df[mapped_df['attack_type'] == "BENIGN"]
    benign_samples = min(len(benign_df), benign_target)
    if benign_samples > 0:
        sampled_dfs.append(benign_df.sample(n=benign_samples, random_state=42))
        
    final_df = pd.concat(sampled_dfs)
    
    # 6. Sort by timestamp
    final_df.sort_values(by='timestamp_raw', inplace=True)
    final_df.drop(columns=['timestamp_raw'], inplace=True)
    
    # 7. Write to JSON
    out_dir = os.path.join(base_dir, "data", "raw")
    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, "network_traffic.json")
    
    with open(out_path, 'w') as f:
        for record in final_df.to_dict(orient='records'):
            f.write(json.dumps(record) + '\n')
            
    # 8. Write malicious IPs
    malicious_ips = final_df[final_df['attack_type'] != "BENIGN"]['src_ip'].unique()
    ref_dir = os.path.join(base_dir, "data", "reference")
    os.makedirs(ref_dir, exist_ok=True)
    ref_path = os.path.join(ref_dir, "malicious_ips.txt")
    
    with open(ref_path, 'w') as f:
        for ip in malicious_ips:
            f.write(ip + '\n')
            
    # 9. Print summary
    print("\n--- CICIDS2017 Conversion Summary ---")
    print(f"Total rows written: {len(final_df)}")
    print("\nRow count per attack_type:")
    print(final_df['attack_type'].value_counts().to_string())
    print(f"\nUnique src_ip count: {final_df['src_ip'].nunique()}")
    print(f"Unique malicious IP count: {len(malicious_ips)}")
    print("\nCleaning steps:")
    print(f"- Unmapped labels dropped: {unmapped_dropped}")
    print(f"- NaN/inf rows dropped: {nan_dropped}")
    print(f"- Duplicate flows dropped: {dup_dropped}")

if __name__ == "__main__":
    convert_cicids()
