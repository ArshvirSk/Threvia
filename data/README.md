# BDA Project Data

This directory contains the datasets required for the Big Data Analytics (BDA) project.

Due to GitHub's file size limits (100MB), the raw CSV and PCAP files are not included in this repository.

## How to download the data

The project uses the **CIC-IDS2017** dataset from the Canadian Institute for Cybersecurity (UNB).

1. Go to the dataset page: [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html)
2. Download the `MachineLearningCVE` and `GeneratedLabelledFlows` archives.
3. Extract them into this `data/raw/` directory.

### Expected Directory Structure
```
data/
├── raw/
│   ├── GeneratedLabelledFlows/
│   │   └── TrafficLabelling_/
│   │       ├── Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv
│   │       └── ...
│   └── MachineLearningCSV/
│       └── MachineLearningCVE/
│           ├── Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv
│           └── ...
└── processed/
```
