# Product Requirements Document — THREVIA

**Threat Recognition, Evaluation & Visualization using Intelligent Analytics**
Course: CSC702 — Big Data Analytics (Sem VII) + CSL702 Big Data Analytics Lab
University of Mumbai, Rev-2019 'C' Scheme (2022-23)

---

## 1. Overview

THREVIA is a Big Data cybersecurity intelligence platform that ingests large-scale network/security logs, detects malicious behavior using distributed processing and streaming algorithms, stores heterogeneous events in a NoSQL store, models attacker/host/service relationships as a graph, and surfaces everything on an interactive threat dashboard.

## 2. Problem Statement

Enterprise security logs (firewall, IDS, proxy, flow records) are high-volume and high-velocity; a single machine or traditional RDBMS cannot process them fast enough to catch attacks (including previously-unseen ones) in near real time, nor can it easily reveal coordinated multi-host attack patterns.

## 3. Objectives

1. Ingest and store large-scale, heterogeneous security event data.
2. Process events at scale using distributed batch (MapReduce) and in-memory (Spark) computation.
3. Classify known attack types and cluster unknown/anomalous behavior.
4. Detect known-malicious IPs/domains and sudden attack spikes in near real time via streaming algorithms.
5. Model attacker–host–port–service relationships as a graph to reveal coordinated attacks.
6. Present findings on an interactive dashboard.

## 4. Syllabus Alignment (CSC702 modules → THREVIA components)

| Syllabus Module                                                                                                                                     | Hours | THREVIA Component                                                                                                                                                                                                          |
| --------------------------------------------------------------------------------------------------------------------------------------------------- | ----- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1. Introduction to Big Data & Hadoop — characteristics, ecosystem                                                                                   | 2     | Overall pipeline framing, ecosystem choice justification                                                                                                                                                                   |
| 2. Hadoop HDFS & MapReduce — distributed file systems, Map/Reduce tasks, combiners, MapReduce algorithms (matrix-vector, relational-algebra ops)    | 8     | HDFS as raw log store; MapReduce jobs for batch feature extraction (e.g., per-IP traffic aggregation via grouping-by-key)                                                                                                  |
| 3. NoSQL — key-value/column/document/graph stores, shared-nothing architecture, master-slave vs peer-to-peer                                        | 10    | MongoDB/Cassandra for heterogeneous security events; justification of column-family (Cassandra) for time-series log data                                                                                                   |
| 4. Mining Data Streams — stream model, sampling, Bloom Filter, Flajolet-Martin (distinct count), DGIM (counting ones in a window), decaying windows | 11    | **Core real-time engine**: Bloom Filter for known-malicious IP/domain lookup, DGIM/decaying windows for detecting attack-rate spikes over sliding time windows, Flajolet-Martin for estimating distinct attacker IP counts |
| 5. Real-Time Big Data Models — recommendation systems, social networks as graphs, clustering of graphs, community discovery                         | 4     | Graph analytics: model attacker–host–port relationships as a graph; community/cluster detection = coordinated-attack-group discovery                                                                                       |
| 6. Data Analytics with R — visualization, data manipulation                                                                                         | 4     | Exploratory analysis and/or R-based visualization component feeding the dashboard                                                                                                                                          |

## 5. Scope

**In scope:** batch + streaming ingestion of network/security logs (e.g., public IDS datasets), classification (Spark MLlib) of known attack categories, Bloom-filter-based malicious IP/domain matching, spike detection over sliding windows, graph-based relationship modeling, a web dashboard.
**Out of scope (v1):** live production network tap integration, packet-level deep inspection, automated response/blocking.

## 6. Functional Requirements

- FR1: Ingest security event logs (IP, port, protocol, timestamp, traffic volume, attack label if available) in batch into HDFS.
- FR2: Run MapReduce jobs for per-entity (IP/port) traffic aggregation and feature extraction (Module 2).
- FR3: Preprocess and extract features in Spark/PySpark; train an ML classification model (Spark MLlib) to label events by attack type.
- FR4: Apply clustering (e.g., k-means on Spark MLlib) to flag previously-unseen/anomalous behavior groups.
- FR5: Maintain a Bloom Filter of known-malicious IPs/domains for O(1)-ish membership testing on incoming events (Module 4).
- FR6: Implement a DGIM-style sliding-window counter (or decaying window) to detect sudden spikes in attack-event rate per host/time-window (Module 4).
- FR7: Estimate distinct attacker-IP counts per time window using the Flajolet-Martin algorithm (Module 4).
- FR8: Store processed/heterogeneous events in MongoDB or Cassandra (Module 3).
- FR9: Build a graph (attacker ↔ host ↔ port ↔ service) and run clustering/community-detection to surface coordinated attack patterns (Module 5).
- FR10: Present an interactive dashboard: attack trend charts, threat severity, anomaly alerts, malicious-entity list, network relationship graph, model performance metrics.

## 7. Non-Functional Requirements

- Batch pipeline must process a multi-GB log dataset within a bounded time window on a local pseudo-distributed Hadoop/Spark cluster.
- Streaming components must process events with sub-second per-event overhead for Bloom Filter/DGIM checks.
- Dashboard refresh latency under 5 seconds for near-real-time feel.

## 8. System Architecture

```
Raw Security Logs (batch files / simulated stream)
        │
        ├──► [Batch Path] HDFS Store ──► MapReduce (aggregation) ──► Spark/PySpark
        │                                                              │
        │                                                    Feature Engineering
        │                                                              │
        │                                              Spark MLlib Classification + Clustering
        │                                                              │
        └──► [Stream Path] Ingestion ──► Bloom Filter (known-bad IP/domain check)
                                       ──► DGIM / Decaying Window (spike detection)
                                       ──► Flajolet-Martin (distinct attacker count)
                                              │
                                              ▼
                                  MongoDB / Cassandra (event store)
                                              │
                                              ▼
                                  Graph Builder (attacker–host–port–service)
                                              │
                                              ▼
                                  Community/Cluster Detection (coordinated attacks)
                                              │
                                              ▼
                                  Dashboard (trends, alerts, graph view, model metrics)
```

## 9. Data Requirements

- Public labeled security datasets: e.g., CICIDS2017/2018, NSL-KDD, or UNSW-NB15 for supervised classification and evaluation.
- A stream simulator that replays log records with timestamps to emulate real-time ingestion for the Bloom Filter/DGIM/FM components.
- A malicious-IP/domain reference list (e.g., public threat-intel feeds) to seed the Bloom Filter.

## 10. Algorithms & Techniques (mapped to syllabus)

- MapReduce: grouping-by-key aggregation for per-IP/per-port traffic summaries (Module 2).
- NoSQL data modeling: column-family (Cassandra) or document (MongoDB) schema for event storage, justified via shared-nothing / distribution-model discussion (Module 3).
- Bloom Filter with false-positive analysis for known-malicious entity lookup (Module 4 — explicit syllabus algorithm).
- DGIM algorithm / decaying windows for counting recent attack events in a sliding window (Module 4 — explicit).
- Flajolet-Martin algorithm for distinct attacker-IP estimation (Module 4 — explicit).
- Graph clustering / community discovery for coordinated-attack detection, modeled on "Clustering of Social-Network Graphs" (Module 5).
- Spark MLlib classification (e.g., Random Forest/Logistic Regression) for attack-type labeling.

## 11. Evaluation Metrics

- Classification: Accuracy, Precision, Recall, F1, ROC-AUC per attack class.
- Clustering: Silhouette score for anomaly clusters; manual validation against known attack subtypes.
- Bloom Filter: measured false-positive rate vs. theoretical bound.
- DGIM/FM: estimation error vs. exact counts on a held-out replay.
- End-to-end: detection latency (time from event ingestion to alert).

## 12. Tech Stack (suggested)

Hadoop (HDFS + MapReduce), Apache Spark/PySpark (incl. MLlib and Spark Streaming/Structured Streaming), MongoDB or Cassandra, NetworkX/GraphX or Neo4j for graph analytics, R or Python (matplotlib/Plotly) for visualization, a web dashboard (Flask/Streamlit/Dash or React + charting library).

## 13. Milestones (Term 1 / Term 2, per CSP701 guidelines)

**Term 1:** literature survey, dataset selection, HDFS/Hadoop setup, MapReduce aggregation pipeline, baseline Spark MLlib classifier, proposal presentation.
**Term 2:** Bloom Filter + DGIM + Flajolet-Martin streaming components, NoSQL storage integration, graph analytics/community detection, dashboard, evaluation, final report and demo.

## 14. Deliverables (per CSP701 report structure)

Abstract, Introduction, Literature Survey (existing SIEM/threat-intel platforms), Limitation of existing systems, Problem Statement & Objectives, Proposed System, Algorithm/design details (MapReduce jobs, streaming algorithms, graph model), Experimental setup, Dataset details, Performance evaluation, Implementation plan for Term 2, Timeline chart, References.

## 15. Risks & Mitigations

- No live network feed available → use a replay simulator over a public labeled dataset to emulate streaming.
- Cluster setup complexity (multi-node Hadoop/Spark) → use a pseudo-distributed single-node setup for development, document scale-out design separately.
- Class imbalance in attack datasets → apply resampling / class-weighted training and report per-class metrics rather than aggregate accuracy alone.
