import json
import random
import time
from datetime import datetime, timedelta
import os

# Ensure directories exist
os.makedirs("data/raw", exist_ok=True)
os.makedirs("data/reference", exist_ok=True)

NUM_EVENTS = 10000
MALICIOUS_IP_COUNT = 50

# Generate some base IP blocks for internal and external
INTERNAL_SUBNET = "192.168.1."
EXTERNAL_SUBNETS = ["203.0.113.", "198.51.100.", "104.16.24.", "8.8.8."]

def generate_ip(is_internal=False):
    if is_internal:
        return f"{INTERNAL_SUBNET}{random.randint(2, 254)}"
    else:
        subnet = random.choice(EXTERNAL_SUBNETS)
        return f"{subnet}{random.randint(1, 254)}"

# Generate a fixed set of malicious IPs
malicious_ips = [generate_ip(is_internal=False) for _ in range(MALICIOUS_IP_COUNT)]

# Write malicious IPs to reference file
with open("data/reference/malicious_ips.txt", "w") as f:
    for ip in malicious_ips:
        f.write(ip + "\n")

attack_types = ["BENIGN", "DoS", "PortScan", "Botnet"]
protocols = ["TCP", "UDP", "ICMP"]
ports = [80, 443, 22, 21, 53, 3306, 8080]

start_time = datetime.now() - timedelta(days=1)

print(f"Generating {NUM_EVENTS} synthetic network events...")
with open("data/raw/network_traffic.json", "w") as f:
    for i in range(NUM_EVENTS):
        is_attack = random.random() < 0.2  # 20% traffic is an attack
        
        if is_attack:
            attack_type = random.choice(attack_types[1:])
            src_ip = random.choice(malicious_ips) # Attack comes from known malicious or new? 80% from known
            if random.random() > 0.8:
                src_ip = generate_ip(is_internal=False)
        else:
            attack_type = "BENIGN"
            src_ip = generate_ip(is_internal=random.random() > 0.8)
            
        dst_ip = generate_ip(is_internal=True)
        
        # Characteristics based on type
        if attack_type == "DoS":
            protocol = "TCP"
            dst_port = 80
            bytes_sent = random.randint(1000, 50000)
            bytes_recv = random.randint(40, 100)
            duration = random.uniform(0.1, 2.0)
        elif attack_type == "PortScan":
            protocol = "TCP"
            dst_port = random.randint(1, 65535)
            bytes_sent = random.randint(40, 60)
            bytes_recv = 0
            duration = random.uniform(0.01, 0.1)
        elif attack_type == "Botnet":
            protocol = "UDP"
            dst_port = 53
            bytes_sent = random.randint(100, 500)
            bytes_recv = random.randint(100, 500)
            duration = random.uniform(1.0, 5.0)
        else:
            protocol = random.choice(protocols)
            dst_port = random.choice(ports)
            bytes_sent = random.randint(40, 10000)
            bytes_recv = random.randint(40, 100000)
            duration = random.uniform(0.1, 120.0)
            
        timestamp = start_time + timedelta(seconds=i * random.uniform(0.1, 1.5))
        
        event = {
            "timestamp": timestamp.isoformat(),
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": random.randint(1024, 65535),
            "dst_port": dst_port,
            "protocol": protocol,
            "bytes_sent": bytes_sent,
            "bytes_recv": bytes_recv,
            "duration": round(duration, 3),
            "attack_type": attack_type
        }
        
        f.write(json.dumps(event) + "\n")

print("Data generation complete.")
