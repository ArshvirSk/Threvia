import sys
import json

def mapper():
    """
    Reads JSON records from STDIN and outputs key-value pairs.
    Key: src_ip|date
         Composite key, not just src_ip. In CICIDS2017 nearly every attack
         (DoS on Wednesday, Botnet Friday morning, PortScan Friday afternoon)
         is launched from the SAME single attacker machine (172.16.0.1).
         Grouping by src_ip alone merges all three attack types into one
         aggregated row, and the reducer's majority-vote label then picks
         whichever attack type has the most connections (PortScan), silently
         erasing DoS and Botnet from the training data. Grouping by
         (src_ip, date) keeps each day's attack campaign as its own record.
    Value: bytes_sent,bytes_recv,duration,attack_type
    """
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue

        try:
            record = json.loads(line)
            src_ip = record.get('src_ip')
            timestamp = record.get('timestamp', '')
            date_part = timestamp[:10] if timestamp else 'unknown'
            key = f"{src_ip}|{date_part}"

            # Extract features for aggregation
            bytes_sent = record.get('bytes_sent', 0)
            bytes_recv = record.get('bytes_recv', 0)
            duration = record.get('duration', 0.0)
            attack_type = record.get('attack_type', 'BENIGN')

            # Output: key \t value
            print(f"{key}\t{bytes_sent},{bytes_recv},{duration},{attack_type}")

        except json.JSONDecodeError:
            pass # Ignore malformed lines

if __name__ == "__main__":
    mapper()
