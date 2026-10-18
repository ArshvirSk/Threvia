"""Convert CICIDS2017 CSVs (GeneratedLabelledFlows) into the project's JSONL format.

The original converter only used Wednesday + Friday because the other two days
were not needed for the first milestone. The learned risk score needs a real
temporal split (train Mon-Wed, test Thu-Fri) and the ALS recommender needs more
than three attack classes, so this version reads all five days.

Two data quirks are handled explicitly:
  * ``Thursday-WorkingHours-Morning-WebAttacks`` contains Windows-1252 bytes
    (0x96 en-dashes), so every file is read as UTF-8 with a latin-1 fallback.
  * that same CSV carries 288k rows with an empty Label column; they are
    dropped rather than silently mapped to BENIGN.

Run:
    python convert_cicids.py --target-total 60000
"""
from __future__ import annotations

import argparse
import json
import os
import sys

import numpy as np
import pandas as pd

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SOURCE_DIR = os.path.join(os.path.dirname(BASE_DIR), "data", "raw",
                          "GeneratedLabelledFlows", "TrafficLabelling_")

FILES = [
    "Monday-WorkingHours.pcap_ISCX.csv",
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv",
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
    "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
    "Friday-WorkingHours-Morning.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
]

COLUMNS = [
    "Source IP", "Source Port", "Destination IP", "Destination Port",
    "Protocol", "Timestamp", "Flow Duration",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets", "Label",
]

# Per-class caps keep every attack class visible without letting DoS/PortScan
# (hundreds of thousands of near-duplicate flows) drown out the rest.
ATTACK_CAPS = {
    "DoS": 7000,
    "DDoS": 7000,
    "PortScan": 7000,
    "BruteForce": 5000,
    "WebAttack": 2000,
    "Botnet": 1900,
    "Infiltration": 36,  # the whole class in CICIDS2017
}

PROTOCOL_MAP = {6: "TCP", 17: "UDP", 1: "ICMP"}


def map_label(raw) -> str | None:
    """Normalise the CICIDS label variants to the project's attack vocabulary."""
    if raw is None or (isinstance(raw, float) and np.isnan(raw)):
        return None
    label = str(raw).replace("\x96", "-").replace("\u2013", "-").strip()
    if not label:
        return None
    if label == "BENIGN":
        return "BENIGN"
    if label.startswith("Web Attack"):
        return "WebAttack"
    mapping = {
        "DoS Hulk": "DoS",
        "DoS GoldenEye": "DoS",
        "DoS slowloris": "DoS",
        "DoS Slowhttptest": "DoS",
        "Heartbleed": "DoS",
        "DDoS": "DDoS",
        "PortScan": "PortScan",
        "FTP-Patator": "BruteForce",
        "SSH-Patator": "BruteForce",
        "Bot": "Botnet",
        "Infiltration": "Infiltration",
    }
    return mapping.get(label)


def read_one(path: str) -> pd.DataFrame:
    """Read only the needed columns, tolerating the latin-1 file."""
    last_error = None
    for encoding in ("utf-8", "latin-1"):
        try:
            df = pd.read_csv(
                path,
                low_memory=False,
                encoding=encoding,
                usecols=lambda c: c.strip() in COLUMNS,
            )
            df.columns = df.columns.str.strip()
            return df
        except UnicodeDecodeError as exc:  # only the WebAttacks file hits this
            last_error = exc
            continue
    raise last_error


def convert(args) -> dict:
    files = [f for f in FILES if not args.days or f.split("-")[0].lower() in args.days]
    missing = [f for f in files if not os.path.exists(os.path.join(SOURCE_DIR, f))]
    if missing:
        print("Error: required source file(s) not found in:")
        print(f"  {SOURCE_DIR}")
        for name in missing:
            print(f"  - {name}")
        print("See data/README.md for the dataset download instructions.")
        sys.exit(1)

    print(f"Loading source CSVs ({len(files)} files)...")
    parts = []
    for name in files:
        path = os.path.join(SOURCE_DIR, name)
        df = read_one(path)
        df["source_file"] = name
        parts.append(df)
        print(f"  {name}: {len(df):,} rows")

    combined = pd.concat(parts, ignore_index=True)
    combined.columns = combined.columns.str.strip()

    # 1. Drop rows with no usable label (the Thursday WebAttacks file has 288k).
    unmapped_raw = int(combined["Label"].isna().sum()) + int(
        (combined["Label"].astype(str).str.strip() == "").sum()
    )
    combined = combined[combined["Label"].notna()].copy()

    # 2. Map labels and drop classes outside the project vocabulary.
    combined["attack_type"] = combined["Label"].map(map_label)
    unmapped_dropped = unmapped_raw + int(combined["attack_type"].isna().sum())
    combined = combined[combined["attack_type"].notna()].copy()

    mapped = pd.DataFrame()
    mapped["src_ip"] = combined["Source IP"].astype(str)
    mapped["dst_ip"] = combined["Destination IP"].astype(str)
    mapped["src_port"] = pd.to_numeric(combined["Source Port"], errors="coerce")
    mapped["dst_port"] = pd.to_numeric(combined["Destination Port"], errors="coerce")
    mapped["protocol"] = pd.to_numeric(combined["Protocol"], errors="coerce").map(
        lambda x: PROTOCOL_MAP.get(x, "TCP")
    )
    mapped["bytes_sent"] = pd.to_numeric(combined["Total Length of Fwd Packets"], errors="coerce")
    mapped["bytes_recv"] = pd.to_numeric(combined["Total Length of Bwd Packets"], errors="coerce")
    mapped["duration"] = pd.to_numeric(combined["Flow Duration"], errors="coerce") / 1_000_000.0

    # CICIDS2017 timestamps are D/M/YYYY H:MM; dayfirst=True is required or
    # "5/7/2017" parses as May 7th instead of July 5th. format="mixed" is also
    # required: files disagree on zero-padding and seconds ("03/07/2017
    # 08:55:58" vs "5/7/2017 8:42"), and a single inferred format silently
    # turns every other row into NaT.
    mapped["timestamp_raw"] = pd.to_datetime(
        combined["Timestamp"], dayfirst=True, format="mixed", errors="coerce"
    )
    mapped["timestamp"] = mapped["timestamp_raw"].apply(
        lambda x: x.isoformat() if pd.notnull(x) else np.nan
    )
    mapped["attack_type"] = combined["attack_type"].values

    numeric_cols = ["src_port", "dst_port", "bytes_sent", "bytes_recv", "duration"]
    mapped.replace([np.inf, -np.inf], np.nan, inplace=True)
    before_nan = len(mapped)
    mapped.dropna(subset=numeric_cols + ["timestamp"], inplace=True)
    nan_dropped = before_nan - len(mapped)

    mapped["src_port"] = mapped["src_port"].astype(int)
    mapped["dst_port"] = mapped["dst_port"].astype(int)
    mapped["bytes_sent"] = mapped["bytes_sent"].astype(int)
    mapped["bytes_recv"] = mapped["bytes_recv"].astype(int)

    before_dup = len(mapped)
    mapped.drop_duplicates(
        subset=["src_ip", "dst_ip", "src_port", "dst_port", "timestamp"], inplace=True
    )
    dup_dropped = before_dup - len(mapped)

    attack_df = mapped[mapped["attack_type"] != "BENIGN"]
    benign_df = mapped[mapped["attack_type"] == "BENIGN"]

    # 3. Stratified attack sample: cap each class, keep everything when small.
    sampled = []
    selected_attacks = {}
    for attack_type, cap in ATTACK_CAPS.items():
        pool = attack_df[attack_df["attack_type"] == attack_type]
        if pool.empty:
            continue
        n = min(len(pool), cap)
        sampled.append(pool.sample(n=n, random_state=args.seed))
        selected_attacks[attack_type] = n

    attack_total = sum(selected_attacks.values())
    benign_budget = max(args.target_total - attack_total, 0)

    # 4. Benign sample spread over days proportionally to each day's supply so
    # Monday (no attacks in CICIDS) is not under-represented.
    benign_df = benign_df.copy()
    benign_df["date"] = benign_df["timestamp"].str[:10]
    day_supply = benign_df["date"].value_counts()
    day_total = int(day_supply.sum())
    for date, supply in day_supply.items():
        share = benign_budget * (supply / day_total) if day_total else 0
        n = min(int(round(share)), int(supply))
        if n > 0:
            sampled.append(benign_df[benign_df["date"] == date].sample(n=n, random_state=args.seed))

    final_df = pd.concat(sampled, ignore_index=True) if sampled else mapped.iloc[0:0]
    if final_df.empty:
        raise SystemExit("Sampling produced no rows; check the source CSVs.")
    final_df.sort_values(by="timestamp_raw", inplace=True)
    final_df.drop(columns=["timestamp_raw", "date"], inplace=True, errors="ignore")

    # 5. Write JSONL.
    out_dir = os.path.dirname(args.out)
    os.makedirs(out_dir, exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        for record in final_df.to_dict(orient="records"):
            f.write(json.dumps(record) + "\n")

    # 6. Known-bad reference list = every source IP seen attacking.
    malicious_ips = sorted(final_df.loc[final_df["attack_type"] != "BENIGN", "src_ip"].unique())
    os.makedirs(os.path.dirname(args.ref_out), exist_ok=True)
    with open(args.ref_out, "w", encoding="utf-8") as f:
        for ip in malicious_ips:
            f.write(f"{ip}\n")

    summary = {
        "rows_written": int(len(final_df)),
        "attack_rows": int(attack_total),
        "benign_rows": int(len(final_df) - attack_total),
        "attack_type_counts": final_df["attack_type"].value_counts().to_dict(),
        "day_counts": final_df["timestamp"].str[:10].value_counts().sort_index().to_dict(),
        "unique_src_ips": int(final_df["src_ip"].nunique()),
        "unique_dst_ips": int(final_df["dst_ip"].nunique()),
        "unique_malicious_ips": len(malicious_ips),
        "dropped_unmapped": int(unmapped_dropped),
        "dropped_nan": int(nan_dropped),
        "dropped_duplicates": int(dup_dropped),
    }
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-total", type=int, default=60000,
                        help="target number of rows in the output JSONL")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--days", nargs="*", default=None,
                        help="optional day prefixes, e.g. monday tuesday")
    parser.add_argument("--out", default=os.path.join(BASE_DIR, "data", "raw",
                                                      "network_traffic.json"))
    parser.add_argument("--ref-out", default=os.path.join(BASE_DIR, "data", "reference",
                                                          "malicious_ips.txt"))
    args = parser.parse_args()

    summary = convert(args)
    print("\n--- CICIDS2017 conversion summary ---")
    print(f"Rows written:      {summary['rows_written']:,}")
    print(f"  attack rows:     {summary['attack_rows']:,}")
    print(f"  benign rows:     {summary['benign_rows']:,}")
    print(f"Attack classes:    {summary['attack_type_counts']}")
    print(f"Rows per day:      {summary['day_counts']}")
    print(f"Unique src IPs:    {summary['unique_src_ips']:,}")
    print(f"Unique dst IPs:    {summary['unique_dst_ips']:,}")
    print(f"Known-bad IPs:     {summary['unique_malicious_ips']}")
    print(f"Dropped: {summary['dropped_unmapped']:,} unmapped, "
          f"{summary['dropped_nan']:,} NaN/inf, "
          f"{summary['dropped_duplicates']:,} duplicates")


if __name__ == "__main__":
    main()
