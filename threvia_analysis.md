# THREVIA — Detailed Analysis & Usefulness Assessment

> **Project**: THREVIA (Big Data Threat Analytics)  
> **Course**: CSC702 / CSL702 — Big Data Analytics, University of Mumbai, Semester VII  
> **Dataset**: CICIDS2017 (Canadian Institute for Cybersecurity)  

---

## 1 · What THREVIA Actually Is

THREVIA is a **local, pseudo-distributed cybersecurity analytics platform** that ingests labelled network-flow records (the CICIDS2017 intrusion-detection dataset), runs them through every major big-data paradigm covered in the CSC702 syllabus, and serves the results through a React dashboard backed by a Flask API.

It is *not* a toy word-count demo. It takes a real-world domain — **network intrusion detection** — and builds a pipeline that moves from raw CSVs to:

- Stream-processed alerts (Bloom filter, DGIM, Flajolet-Martin)
- Batch-aggregated features (Hadoop Streaming MapReduce)
- ML classification (Spark MLlib + scikit-learn)
- Graph analytics (PageRank, Louvain community detection)
- Polyglot NoSQL storage (MongoDB, Redis, Cassandra)
- Explainable predictions (SHAP)
- A live dashboard with investigation, benchmarking, and evaluation pages

---

## 2 · Data Pipeline Architecture

```mermaid
flowchart TD
    A["CICIDS2017 CSVs<br/>8 files, 5 weekdays"] -->|convert_cicids.py| B["data/raw/network_traffic.json<br/>60,000 JSONL flow records"]
    B -->|streaming/simulator.py| C["Stream Processing<br/>Bloom · DGIM · FM"]
    B -->|batch/run_mapreduce.py| D["MapReduce Aggregation<br/>mapper → shuffle → reducer"]
    D -->|batch/spark_ml.py| E["Spark MLlib<br/>RF classifier + K-Means"]
    B -->|risk/train.py| F["Risk Model<br/>34-feature host×window table<br/>Spark RF + baselines"]
    B -->|mapreduce/run_all.py| G["PageRank + Relational Algebra<br/>join · select · project · set-ops"]
    F -->|explanations/shap_explain.py| H["SHAP Explanations<br/>TreeSHAP on sklearn surrogate"]
    C --> I["artifacts/**/*.json"]
    D --> I
    E --> I
    F --> I
    G --> I
    H --> I
    I -->|api/app.py<br/>Flask + CORS| J["React Dashboard<br/>Vite on :5173"]
    I -.->|optional| K["Polyglot Storage<br/>MongoDB · Redis · Cassandra"]
```

### 2.1 Data Ingestion — [convert_cicids.py](THREVIA/convert_cicids.py)

The converter reads all 8 CICIDS2017 CSV files across 5 weekdays (Monday through Friday), maps the raw CICIDS labels (e.g., `DoS Hulk`, `FTP-Patator`, `SSH-Patator`) to 7 normalised attack classes (`DoS`, `DDoS`, `PortScan`, `BruteForce`, `WebAttack`, `Botnet`, `Infiltration`), and produces a 60,000-row stratified sample in JSONL format.

Key design decisions:
- **Stratified attack caps** prevent dominant classes (DoS, PortScan have hundreds of thousands of flows) from drowning out rare ones (Infiltration has only 36 rows total)
- **Benign rows are spread proportionally** across days so Monday (no attacks in CICIDS) still has benign representation
- **Handles encoding quirks**: the Thursday WebAttacks CSV contains Windows-1252 bytes; the converter retries with `latin-1` fallback
- **Outputs a malicious-IP reference list** from every source IP seen attacking — this seeds the Bloom filter

Each JSONL row has: `src_ip`, `dst_ip`, `src_port`, `dst_port`, `protocol`, `timestamp`, `bytes_sent`, `bytes_recv`, `duration`, `attack_type`.

---

## 3 · Streaming Analytics Layer (Module 4 Alignment)

> **Syllabus coverage**: Bloom Filter (§4.3), DGIM Algorithm (§4.5), Flajolet-Martin Algorithm (§4.4), Stream Data Model (§4.1), Sampling (§4.2)

### 3.1 Bloom Filter — [bloom_filter.py](THREVIA/streaming/bloom_filter.py)

A textbook probabilistic set-membership structure:

- **Bit array** of size `m = -(n · ln(p)) / (ln2)²` for `n` expected items at false-positive rate `p`
- **k hash functions** via MurmurHash3 (mmh3), with MD5 fallback when mmh3 is not installed
- Each `add(item)` sets `k` bits; `check(item)` returns `True` only if *all* `k` positions are set
- A `theoretical_fp_rate(inserted)` method returns `(1 − e^(−kn/m))^k` so the benchmark can compare empirical vs theoretical rates

**Role in the pipeline**: loaded with the known-malicious IP list, then every incoming event's source IP is tested. A positive hit flags the event as `is_known_bad = True`, which influences the downstream alert severity (a Bloom-flagged host at the global alert P99 rate is classified as CRITICAL).

### 3.2 DGIM Counter — [dgim.py](THREVIA/streaming/dgim.py)

Implements the **Datar-Gionis-Indyk-Motwani** algorithm for counting 1-bits in the last `N` bit positions of a stream, using `O(log² N)` memory:

- Maintains a deque of `(size, end_position)` buckets in chronological order
- On receiving a `1` bit: appends a size-1 bucket, then runs the **carry rule** — whenever three buckets of the same size exist, the two oldest merge into one bucket of double size. This cascades until every size has at most 2 buckets
- Expired buckets (those whose position is before `current_position − window_size + 1`) are pruned
- `count()` returns `sum(all sizes) − oldest_size / 2`, which is the standard DGIM estimate (never more than 50% error)

The project also implements a **DecayingWindow** alongside DGIM, which is used for real-time spike detection: each host's exponentially decayed attack count is tracked, and a rising-edge alert fires when the count crosses a configurable threshold.

### 3.3 Flajolet-Martin — [flajolet_martin.py](THREVIA/streaming/flajolet_martin.py)

Estimates the number of distinct elements in a stream using the trailing-zeros method:

- Maintains `num_hashes` independent hash slots, each tracking the maximum number of trailing zeros seen
- Three estimation variants:
  1. **Canonical FM**: `2^(mean R) / φ` where `φ = 0.77351`
  2. **Median-of-hashes**: takes the median of per-hash `2^R / φ` estimates (robust against outlier hash registers)
  3. **Median-of-means** (stochastic averaging): splits hash slots into groups, estimates per-group, takes the median

**Role in the pipeline**: fed every source IP that participates in an attack event. The estimate gives the "distinct attackers" count shown on the dashboard. In the risk model, per-window FM sketches estimate each host's distinct peer count as a feature.

### 3.4 Stream Simulator — [simulator.py](THREVIA/streaming/simulator.py)

Replays the JSONL events sequentially, applying all three streaming algorithms per event:

1. **Bloom check** on source IP → flags `is_known_bad`
2. **DecayingWindow spike detection** → computes a per-host decayed attack rate; alerts fire on the **rising edge** (first crossing of the threshold per burst, not every event above it)
3. **Flajolet-Martin** → accumulates distinct attacker estimates

Outputs: `data/processed/alerts.json`, enriched events to the local DB.

---

## 4 · Batch Processing (Module 2 Alignment)

> **Syllabus coverage**: MapReduce Map/Reduce/Shuffle (§2.2), Hadoop Streaming, Distributed aggregation

### 4.1 MapReduce Feature Aggregation

| Component | File | Protocol |
|---|---|---|
| Mapper | [mapper.py](THREVIA/batch/mapper.py) | Hadoop Streaming (stdin → stdout) |
| Shuffle | Python in-memory key sort | Equivalent to `sort -k1,1` |
| Reducer | [reducer.py](THREVIA/batch/reducer.py) | Hadoop Streaming (stdin → stdout) |
| Driver | [run_mapreduce.py](THREVIA/batch/run_mapreduce.py) | Local pipe or `hadoop jar` |

**Mapper** reads each JSONL record, extracts `(src_ip|date)` as the composite key (because in CICIDS2017, nearly all attacks come from the same single machine — grouping by `src_ip` alone would merge different days' attack types and the reducer's majority vote would silently erase minority classes). The value is `bytes_sent,bytes_recv,duration,attack_type`.

**Reducer** aggregates per key: total bytes sent/received, total duration, connection count, averages, majority attack type, and an `is_attacker` flag.

**Driver** orchestrates the local pipe (mapper → sort → reducer) and also supports a `--hadoop` flag that submits the same scripts through `hadoop-streaming.jar` for a real HDFS cluster.

### 4.2 Spark MLlib Classifier — [spark_ml.py](THREVIA/batch/spark_ml.py)

Runs on the aggregated features:

- **Temporal split**: Mon–Wed train, Thu–Fri test (never random)
- **Class-weighted RandomForestClassifier** (80 trees, max depth 6) via Spark MLlib
- **K-Means clustering** (k=4) with silhouette evaluation
- Exports `artifacts/eval/spark_predictions.json` for downstream SHAP fidelity measurement

This runs on Spark `local[2]` — pseudo-distributed mode.

---

## 5 · MapReduce PageRank & Relational Algebra (Module 2 Deep Alignment)

> **Syllabus coverage**: Matrix-Vector Multiplication by MapReduce (§2.3), Relational-Algebra Operations (§2.3)

### 5.1 PageRank — [pagerank.py](THREVIA/mapreduce/pagerank.py)

Implements PageRank as iterative matrix-vector multiplication via MapReduce:

- Builds a **column-stochastic transition matrix** from the IP communication graph: `M[v][u] = w(u,v) / out_weight(u)`
- Each iteration is a map-reduce job:
  - **Map**: for each edge `(u → v)`, emit `(v, α · v[u] · M[v][u])`
  - **Reduce**: sum all partial products per row `v`
  - Post-reduce: apply damping `(1−α)/N` and dangling mass redistribution `α · dangling_mass / N`
- Iterates until L1 convergence below `10⁻⁶` or 100 iterations
- **Validated against NetworkX** `pagerank()` with a tolerance of `10⁻⁴`

The mapper ([pagerank_mapper.py](THREVIA/mapreduce/pagerank_mapper.py)) and reducer ([pagerank_reducer.py](THREVIA/mapreduce/pagerank_reducer.py)) follow the Hadoop Streaming protocol (TSV on stdin/stdout) and can be submitted directly to a real Hadoop cluster.

### 5.2 Relational Algebra — [relational.py](THREVIA/mapreduce/relational.py)

Four relational-algebra operations, each implemented as mapper→shuffle→reducer:

| Operation | Description | Mapper | Reducer |
|---|---|---|---|
| **Natural Join** | Joins flow records with threat-intel IPs on `src_ip` or `dst_ip` | `join_mapper.py` | `join_reducer.py` |
| **Selection** | `dst_port ∈ {22,53,80,443} AND bytes_sent > 1000` | `select_mapper.py` | — (map-only) |
| **Projection** | `π(src_ip, dst_port)` with duplicate elimination | `project_mapper.py` | `project_reducer.py` |
| **Set Operations** | Union/Intersection/Difference of attacker IPs across two days | `setops_mapper.py` | `setops_reducer.py` |

All are verified against pandas equivalents in [test_relational.py](THREVIA/tests/test_relational.py).

---

## 6 · Learned Risk Score (Advanced Feature)

> **Goes beyond syllabus** — integrates Modules 2, 4, and 5 into a predictive system.

### 6.1 Feature Engineering — [features.py](THREVIA/risk/features.py)

Builds a **host × time-window** table with **34 features** across four categories:

| Category | Features | Count |
|---|---|---|
| **Traffic** | flows_sent, flows_recv, flows_total, bytes_sent, bytes_recv, unique_dst, unique_src, unique_ports, peer_count, avg_duration | 10 |
| **Stream** | dgim_count, dgim_trend, fm_distinct_peers, prev_attack_flows, prev_attack_classes, prev_{attack_type}×7 | 12 |
| **Graph** | out_degree, in_degree, pagerank, betweenness, community_size, community_attack_frac, hops_to_known_bad, infection_exposure, known_bad | 9 |
| **Cluster** | cluster, cluster_distance, cluster_is_high_risk | 3 |

**Leakage prevention** is a first-class design concern:

- Traffic/stream features aggregate only events *inside* window `t`
- Graph features come from an hourly snapshot taken **before** the start of `t`, built only from edges with timestamps strictly before that snapshot
- The label `label_next = 1` when the host is source or destination of a non-BENIGN flow in window `t+1`
- K-Means is fitted on training days only
- Enforced by [test_risk_leakage.py](THREVIA/tests/test_risk_leakage.py)

### 6.2 Model Training — [train.py](THREVIA/risk/train.py)

- **Model**: Spark MLlib RandomForestClassifier (120 trees, max depth 6, class-weighted)
- **Split**: Mon–Wed train, Thursday validation, Friday test. *Never* a random split
- **Baselines**: hand-weighted heuristic, logistic regression — scored on the same rows
- **Surrogate**: a scikit-learn RandomForest trained on identical features/labels, saved as `surrogate.joblib` for SHAP explanations
- **Attacker watchlist**: exponentially decayed attack count per source IP (half-life 15 minutes)

### 6.3 Reported Performance (Friday test, 60k events)

| Model | P@5 | P@10 | PR-AUC | ROC-AUC |
|---|---|---|---|---|
| **Learned RF** | 0.720 | 0.431 | 0.802 | 0.962 |
| Heuristic | 0.532 | 0.445 | 0.563 | 0.930 |
| Logistic | 0.348 | 0.287 | 0.162 | 0.633 |

---

## 7 · NoSQL & Polyglot Storage (Module 3 Alignment)

> **Syllabus coverage**: Key-Value stores (§3.2), Column Family stores (§3.2), Document stores (§3.2), NoSQL architecture patterns (§3.2)

### [storage/abstraction.py](THREVIA/storage/abstraction.py)

Four storage backends, each chosen for the access pattern it serves best:

| Store | Backend | Data Model | Access Pattern | Fallback |
|---|---|---|---|---|
| **Cache** | Redis | Key-Value | Fast TTL-based caching of API responses | JSON file with expiry timestamps |
| **DocumentStore** | MongoDB | Document | Risk scores, alert collections, SHAP explanations | JSON files under `artifacts/storage/documents/` |
| **TimelineStore** | Cassandra | Column Family | `PRIMARY KEY ((host, day), ts)` — per-host event timeline | JSONL files per `(host, day)` |
| **GraphStore** | NetworkX | Graph | In-process; Neo4j not in stack | — |

**Graceful degradation**: each backend is probed once at startup. If unreachable, the layer silently falls back to local files and reports the status via `/api/storage`. The app never breaks because Docker is not running.

Docker Compose ([docker-compose.yml](THREVIA/docker-compose.yml)) provisions MongoDB 6, Redis 7 Alpine, and Cassandra 4.1 with health checks.

---

## 8 · Graph Analytics (Module 5 Alignment)

> **Syllabus coverage**: Social Networks as Graphs (§5.3), Community Detection (§5.3), Clustering of Social-Network Graphs (§5.3)

### [graph_analytics.py](THREVIA/graph/graph_analytics.py)

- Builds a **directed** IP communication graph (src → dst) from events, weighted by bytes sent
- Ports are deliberately excluded as nodes — they create degenerate "hairball" topologies
- **Louvain community detection** on the undirected projection (falling back to weakly connected components on older NetworkX)
- Computes per-node: degree, role (attacker/host), community membership
- Top-8 destination ports are surfaced separately

The graph data feeds:
1. The **Network** dashboard page (force-directed layout, community coloring)
2. The risk model's **graph features** (hourly snapshot PageRank, betweenness centrality, hops to known-bad hosts, community attack fraction)

---

## 9 · Evaluation Framework

### [evaluation/](THREVIA/evaluation/) — 10 modules

| Module | Artifact | What It Measures |
|---|---|---|
| [classifier_metrics.py](THREVIA/evaluation/classifier_metrics.py) | `classifier_metrics.json` | Temporal confusion matrix, per-class P/R/F1, PR-AUC, ROC-AUC |
| [leave_one_out.py](THREVIA/evaluation/leave_one_out.py) | `leave_one_out.json` | Per-attack-class: refit without it, measure holdout detection |
| [lead_time.py](THREVIA/evaluation/lead_time.py) | `lead_time.json` | Early-warning lead time (threshold calibrated on Thursday validation) |
| [complementarity.py](THREVIA/evaluation/complementarity.py) | `complementarity.json` | Detection fraction per attack class by Bloom, DGIM, K-Means, RF |
| [threshold_curve.py](THREVIA/evaluation/threshold_curve.py) | `threshold_curve.json` | DGIM precision/recall vs threshold sweep |
| [calibration.py](THREVIA/evaluation/calibration.py) | `calibration.json` | Brier score, ECE, reliability diagram, alert-budget curve |
| [incidents.py](THREVIA/evaluation/incidents.py) | `incidents.json` | Alert → incident merging (source/community + 15-min gap) |
| [forecast.py](THREVIA/evaluation/forecast.py) | forecast artifacts | Predictive analytics |

---

## 10 · Explainability — SHAP

### [shap_explain.py](THREVIA/explanations/shap_explain.py)

Spark MLlib's RandomForest has no Python TreeSHAP path. The project solves this honestly:

1. `risk/train.py` trains a **scikit-learn RandomForest surrogate** on the identical features and labels
2. `shap_explain.py` runs `shap.TreeExplainer` on the surrogate
3. The artifact explicitly labels the method as "surrogate, not Spark model"
4. When the Spark prediction artifact exists, **surrogate ↔ Spark hard-label agreement** (fidelity) is reported — not just surrogate accuracy

For each explained row: the top-5 SHAP contributions (feature name, feature value, SHAP value) are stored. An additivity error check validates `base_value + Σ shap_values ≈ prediction`.

---

## 11 · Benchmarks

### [benchmarks/](THREVIA/benchmarks/)

| Benchmark | Measures |
|---|---|
| `bloom_bench.py` | Empirical FP rate vs theoretical `(1−e^(−kn/m))^k`, false negatives, occupancy, throughput |
| `fm_bench.py` | Real 5-min-window FM estimates + synthetic 100k→10M distinct-item curve |
| `dgim_bench.py` | Sliding-window error vs 50% bound, bucket memory usage |
| `scalability_bench.py` | pandas vs Hadoop Streaming vs PySpark at 60k → 2.8M rows; Spark partition sweep |
| `streaming_bench.py` | End-to-end Bloom→DGIM→FM replay throughput, per-event p50/p95/p99 latency |

The scalability benchmark uses **replicated copies** (not new data) to reach 2.8M rows and is honest about it. The artifact explicitly states that **Spark never overtakes pandas on a single machine** — JVM startup and shuffle overhead only amortise on a cluster.

---

## 12 · Frontend Dashboard

### React + Vite — [frontend/src/](THREVIA/frontend/src/)

**8 pages**, **12 components**:

| Page | What It Shows |
|---|---|
| **Overview** | Metric cards (events, attacks, Bloom hits, spikes), Risk Radar (targets + attacker watchlist), traffic timeseries, risk calibration card |
| **Alerts** | Rising-edge alerts with severity tiers (CRITICAL/HIGH/MEDIUM/LOW), incidents grouped by source/community, threshold slider with precision/recall readout |
| **Network** | Force-directed graph, community coloring, PageRank rankings, top ports |
| **Investigate** | Per-IP deep dive: Bloom filter probe details, attack breakdown, SHAP contributions, risk timeline, known-bad contacts from relational join |
| **Model Insights** | PR-AUC, ROC-AUC, confusion matrix, per-class P/R/F1, leave-one-out table, detector complementarity, SHAP surrogate fidelity |
| **Benchmarks** | All five benchmark visualisations, machine specs, scalability curves |
| **Forecast** | Predictive analytics |
| **How It Works** | Architecture explanation |

---

## 13 · Test Suite

### [tests/](THREVIA/tests/) — 10 test files

| Test | Validates |
|---|---|
| `test_bloom.py` | Zero false negatives; FP rate bounded by theory |
| `test_dgim.py` | Count within 50% of exact; bucket memory logarithmic |
| `test_pagerank.py` | MR PageRank matches `networkx.pagerank` within `10⁻⁴` |
| `test_relational.py` | Join, selection, projection, set-ops match pandas |
| `test_risk_leakage.py` | Future events cannot change past feature rows |
| `test_risk_metrics.py` | P@k, PR-AUC, ROC-AUC computation correctness |
| `test_evaluation.py` | Temporal split, incident merging, calibration |
| `test_explanations.py` | SHAP shape handling |
| `test_recommender.py` | Recommender metric correctness |
| `test_storage.py` | Fallback behaviour when backends are unreachable |

---

## 14 · Syllabus Coverage Map

| Syllabus Module | Topics | THREVIA Coverage | Depth |
|---|---|---|---|
| **1. Intro to Big Data & Hadoop** | Big Data characteristics, Hadoop ecosystem | Dataset (CICIDS2017 = 2.8M+ raw rows, 5V characteristics), Hadoop Streaming, Spark, Docker compose | ✅ Good |
| **2. HDFS & MapReduce** | Map tasks, reduce tasks, combiners, matrix-vector multiplication, relational algebra | Full mapper/reducer with Hadoop Streaming protocol, shuffle step, PageRank as matrix-vector product, join/select/project/set-ops | ✅ Excellent |
| **3. NoSQL** | Key-Value, Document, Column Family, Graph stores | Redis (KV), MongoDB (Document), Cassandra (Column Family), NetworkX (Graph) — all four patterns with polyglot abstraction + fallback | ✅ Excellent |
| **4. Mining Data Streams** | Bloom Filter, DGIM, Flajolet-Martin, stream model | Full implementations with correctness tests, benchmarks against theoretical bounds, real-data and synthetic evaluations | ✅ Excellent |
| **5. Real-Time Models** | Recommendation systems, social network graphs, community detection | Louvain community detection, PageRank centrality, ALS recommender (tried + honestly removed for hit@3=0), attacker-target network | ✅ Good |
| **6. Data Analytics with R** | R basics, data viz | Not present (uses Python ecosystem instead) | ❌ Missing |

### Lab Experiment Coverage

| Exp. | Lab Requirement | THREVIA | Status |
|---|---|---|---|
| 1\* | Hadoop HDFS Practical | Hadoop Streaming mapper/reducer, `--hadoop` flag | ✅ |
| 3\* | NoSQL (MongoDB / Cassandra / HBase) | MongoDB + Cassandra + Redis with Docker | ✅ |
| 4 | MapReduce Word Count | MapReduce feature aggregation (more advanced than word count) | ✅ |
| 5 | MR Matrix Multiplication, Joins, Sorting | PageRank as matrix-vector product, relational joins, set operations | ✅ |
| 7\* | Data Stream Algorithms (DGIM / Bloom / FM) | All three implemented, benchmarked, and tested | ✅ |
| 8 | Social Network Analysis | Louvain community detection, graph analytics, PageRank | ✅ |
| 9 | Data Visualization | React dashboard with charts, force-directed graph | ✅ |
| 11\* | Mini Project | Cybersecurity analytics on CICIDS2017 | ✅ |

---

## 15 · Critical Usefulness Assessment

### Is It Actually Useful?

#### What Works Well

1. **Genuine integration**: This is not six disconnected demos stapled together. The Bloom filter feeds into the alert severity system; DGIM counts become risk features; PageRank from MapReduce flows into the graph features table; the polyglot storage layer serves the actual API. Each component is a working part of a whole.
2. **Honest evaluation**: The project does not hide its weaknesses. The lead-time module reports that only 3 of 11 attacked hosts were warned beforehand. The classifier recall is explicitly 0 on the temporal test split (two attacker rows in training). The scalability benchmark says Spark never beats pandas on a single machine. The ALS recommender was tried, measured at hit@3=0, and removed. These are signs of real engineering maturity, not academic hand-waving.
3. **Leakage-safe temporal methodology**: Most student projects do random train/test splits on time-series data, which makes metrics look good but is completely unrealistic. THREVIA uses Mon–Wed train, Thursday validation, Friday test — and enforces it with automated tests.
4. **Production-quality patterns**: Atomic file writes (write to temp, then `os.replace`), provenance metadata on every artifact, graceful storage degradation, rising-edge alert deduplication, structured error handling.
5. **Real dataset**: CICIDS2017 is a standard intrusion-detection benchmark used in published research, not a toy dataset.

#### What Doesn't Work / Limitations

1. **No actual distributed execution**: Everything runs on `local[2]` or a local pipe. Hadoop Streaming support exists (`--hadoop` flag) but the committed results come from local mode. This is a lab constraint, not a design flaw, but it means the scalability story is theoretical.
2. **Module 6 (R) is absent**: The syllabus devotes 4 hours to R and the lab lists R-based experiments. THREVIA uses Python exclusively.
3. **Risk model training data is extremely imbalanced**: Only 2 attacker rows in the Mon–Wed training days means the classifier predicts BENIGN everywhere. The model is honest about this (PR-AUC and per-class recall are shown, not hidden behind 99% accuracy), but the predictive value on the temporal test is genuinely poor. The heuristic actually wins P@10.
4. **FM is weak on small cardinalities**: Real windows have tens of hosts, and FM's error at that scale is ~69%. The synthetic benchmark shows it working at 10M, but the live dashboard numbers are noisy estimates. This is inherent to FM, not a bug.
5. **Pseudo-distributed is not distributed**: The Docker compose runs all three NoSQL systems on localhost. The Cassandra schema uses `replication_factor = 1`. This demonstrates the data model patterns but not the distributed-systems properties (consistency, partition tolerance, multi-node replication) that make NoSQL interesting.
6. **The recommender was removed**: ALS, popularity, and content-based recommendation all scored hit@3 = 0.0 and were honestly cut. This means Module 5's "recommendation systems" coverage is only theoretical (the code exists in `recommender/` but is not served by the UI or API).

#### Bottom-Line Verdict

> **THREVIA is a well-engineered, syllabus-comprehensive mini project that demonstrates genuine understanding of big-data concepts through a cohesive cybersecurity use case.** It covers 5 of 6 syllabus modules with working code, tests, benchmarks, and a dashboard — far exceeding a typical student project that chains together disconnected "hello world" demos.
>
> Its weaknesses (no R, pseudo-distributed only, weak classifier on the temporal split, removed recommender) are real but either inherent constraints of the lab environment or honestly reported limitations.
>
> **For a CSC702/CSL702 mini project, this is strong work.** For a production intrusion-detection system, it would need a real cluster, more training data diversity, and probably a different model architecture — but that's not what a course project is for.

---

## 16 · Technology Stack Summary

| Layer | Technology |
|---|---|
| Data Processing | Python, pandas, PySpark |
| Batch Processing | Hadoop Streaming (local pipe), Apache Spark `local[2]` |
| Stream Processing | Custom Python (Bloom, DGIM, FM) |
| ML | Spark MLlib RandomForest, scikit-learn (surrogate + baselines), K-Means |
| Explainability | SHAP TreeExplainer |
| Graph | NetworkX (PageRank, Louvain, betweenness centrality) |
| Storage | MongoDB 6, Redis 7, Cassandra 4.1, JSON/JSONL fallback |
| API | Flask + Flask-CORS |
| Frontend | React, Vite, Recharts |
| Testing | pytest |
| Containerisation | Docker Compose |
| Build | GNU Make |

---

## 17 · Syllabus Alignment & Out-of-Syllabus Analysis

### 17.1 Beyond-Syllabus Features (Out-of-Syllabus Additions)

THREVIA includes several production-grade additions that extend well beyond the requirements of Mumbai University's CSC702 syllabus:

1. **Explainable AI (XAI) with SHAP**: Model interpretability via TreeSHAP on a verified surrogate model, providing local feature attribution for flagged hosts.
2. **Strict Temporal Leakage Prevention**: Mon–Wed train, Thursday validation, and Friday test splits with automated tests (`test_risk_leakage.py`) ensuring no future graph edges or statistics leak into past windows.
3. **Probability Calibration & Reliability Curves**: Brier score, Expected Calibration Error (ECE), and alert budget analysis rather than relying solely on naive accuracy.
4. **Alert Correlation & Incident Aggregation**: Merging streaming alerts by source IP or graph community within a 15-minute sliding window (8.9× compression from 471 raw alerts to 53 incidents).
5. **Polyglot Storage Abstraction with Fallbacks**: Automatic runtime detection of Redis, MongoDB, and Cassandra with graceful degradation to JSON/JSONL without service disruption.
6. **Empirical vs. Theoretical Benchmarking**: Validating algorithmic performance against theoretical bounds (Bloom FPR $(1 - e^{-kn/m})^k$ and DGIM 50% bound).

### 17.2 Missing or Replaced Syllabus Topics

1. **Module 6 (R Programming & R Visualization)**: Entirely replaced by Python (pandas, PySpark, NetworkX) and a full React/Recharts web dashboard.
2. **Module 5.1/5.2 (Recommendation Systems)**: ALS collaborative filtering was implemented and evaluated in `recommender/`, but yielded Hit@3 = 0.0 due to cyber graph sparsity and was removed from the active UI.
3. **Lab Ecosystem Tools (Hive, Pig, Sqoop)**: Not included in the stack; replaced with PySpark DataFrames, Hadoop Streaming, and NoSQL drivers.
4. **Physical Multi-Node Cluster**: Implemented in local pseudo-distributed mode (`local[2]` Spark, Hadoop Streaming protocol, Docker Compose).
