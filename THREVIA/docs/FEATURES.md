# Feature → syllabus map

This document maps the extended THREVIA components to the CSC702 modules and
CSL702 laboratory experiments they exercise, and records what each feature
actually measures. Module titles follow the course scheme used in
`THREVIA-BDA-PRD.md`; experiment numbers follow the lab list used for this
project (1, 3, 5, 6, 7, 8, 10).

---

## 1. Coverage table

| Component | CSC702 module | CSL702 experiment | Evidence produced |
|-----------|---------------|-------------------|-------------------|
| `batch/mapper.py`, `batch/reducer.py`, `batch/run_mapreduce.py` | 2 — Hadoop HDFS & MapReduce | 1 — HDFS / MapReduce aggregation | per-IP aggregation, local and `--hadoop` submission path |
| `mapreduce/pagerank*.py` | 2 — MapReduce algorithms (matrix–vector multiplication) | 3 — iterative matrix–vector / PageRank | `artifacts/pagerank/scores.json`, NetworkX validation |
| `mapreduce/join_*.py`, `select_mapper.py`, `project_*.py`, `setops_*.py` | 2 — relational-algebra operations | 3 — join / selection / projection / set ops | `artifacts/relational/*.json`, pandas equality tests |
| `streaming/bloom_filter.py`, `benchmarks/bloom_bench.py` | 4 — Mining data streams | 6 — Bloom filter | FPR vs theoretical bound, zero-FN check |
| `streaming/flajolet_martin.py`, `benchmarks/fm_bench.py` | 4 — Mining data streams | 7 — Flajolet-Martin | relative error vs exact distinct counts |
| `streaming/dgim.py`, `benchmarks/dgim_bench.py` | 4 — Mining data streams | 8 — DGIM | error vs exact window count, 50% bound, bucket count |
| `storage/abstraction.py`, `docker-compose.yml` | 3 — NoSQL, shared-nothing | 5 — MongoDB/Cassandra/Redis | `/api/storage`, documented schemas, file fallbacks |
| `recommender/` | 5 — Real-time models / recommendation | 10 — recommender system | training code retained; removed from the product UI after 0.0 hit@3 |
| `risk/` | 2 (Spark batch), 5 (graph/community), 6 (analytics) | 10 (model comparison) | temporal-split metrics, scores, rule-derived current stage |
| `evaluation/` | 6 (analytics / interpretation) | 10 (model evaluation) | leave-one-class-out, lead time, complementarity, threshold curve, incidents |
| `frontend/` Benchmarks + Risk Radar + Investigate + Alerts | 6 — Data analytics & visualization | 1–10 reporting | artifact-backed charts, no hard-coded numbers |
| `explanations/` | 6 — analytics / interpretation | 10 (model interpretation) | SHAP top-5 contributions on a documented surrogate |

**Module 1 (Introduction / ecosystem)** is covered by the overall batch+stream
architecture and the tool choices (`docs/storage.md` explains why each store is
used). **Module 6 (R)** is deliberately implemented with pandas/Recharts rather
than R; the existing `How It Works` page already documents that substitution.

---

## 2. Feature 1 — learned risk score

### What is learned

For each `(host, 5-minute window)` the feature table contains 34 model
features, grouped as:

- **Cluster:** K-Means id, distance to centroid, high-risk-cluster flag
  (cluster 1 is the high-risk cluster in the existing pipeline).
- **Graph:** in/out degree, hourly snapshot PageRank, sampled betweenness,
  Louvain community id and size, fraction of the community already flagged,
  shortest-path hops to a known-bad node (capped at 3+), infection exposure.
- **Stream:** DGIM count over the last 12 windows and its slope, FM distinct
  peers.
- **History:** previous-window flow and attack counts, one column per attack
  class.
- **Flow summaries:** volumes, bytes, unique peers/ports, mean duration.

### Label definition

`label_next = 1` when the host is the source **or** destination of a non-BENIGN
flow in window `t+1`. A host with no flows at all in `t+1` is not scored as a
positive. This definition is documented in `risk/labels.py` and is the target
used by all three models.

### Split and leakage

- Train: 2017-07-03 → 2017-07-05 (Mon–Wed)
- Validation: 2017-07-06 (Thu)
- Test: 2017-07-07 (Fri)

No random split. Graph snapshots are refreshed hourly and a window only sees a
snapshot taken at or before its start; stream features are accumulated up to the
window end; labels come from the following window. `tests/test_risk_leakage.py`
checks that future events do not enter a window's feature row.

### Models

1. Spark MLlib `RandomForestClassifier` with balanced class weights (falls back
   to scikit-learn if the JVM cannot start, and records which backend ran).
2. Hand-weighted heuristic (cluster + exposure + history).
3. Logistic regression.

### Measured result (Friday test, 60k events)

| Model | P@5 | P@10 | P@20 | ROC-AUC | PR-AUC |
|-------|-----|------|------|---------|--------|
| Learned RF | 0.720 | 0.431 | 0.253 | 0.962 | 0.802 |
| Heuristic | 0.532 | 0.445 | 0.262 | 0.930 | 0.563 |
| Logistic | 0.348 | 0.287 | 0.223 | 0.633 | 0.162 |

Calibration bins and precision/recall at k=5/10/20 are in
`artifacts/risk/metrics.json`. The learned model wins at P@5, ROC-AUC and
PR-AUC, while the heuristic is slightly better at P@10 and P@20 (0.445 vs 0.431
and 0.262 vs 0.253). That result is reported, not hidden.

### Current stage (plain rule, not a prediction)

Stage is a deterministic label-to-stage rule rather than a sequence prediction,
because every host inherited the same sticky-state answer from the removed
predictor. The field shown is:

```
PortScan / BruteForce    -> Recon
Botnet / WebAttack /
Infiltration             -> Compromise
DoS / DDoS               -> Impact
no attack label          -> Normal
```

When a window contains several classes, the most severe stage wins. The UI
shows this stage as-is and never extrapolates it forward.

### UI

- Overview: Risk Radar split into **Likely targets** (internal, not
  Bloom-flagged, learned risk) and **Active attacker watchlist** (external or
  flagged source IPs ranked by decayed attack count), plus the
  learned-vs-baseline card and lead-time stats.
- Investigate: full risk timeline, rule-derived current stage, SHAP
  contributions, ground-truth next window (for evaluation), PageRank and
  known-bad contacts.
- No ALS likely-attack chips and no stage-prediction tiles.

---

## 3. Feature 2 — benchmarks

Each script writes one JSON file and returns a non-zero exit on failure.

### Bloom (`benchmarks/bloom_bench.py`)

For `(n=1k/5k/20k, target FPR=1%/5%)`, the filter size and hash count are
computed from the standard formulas, then 20k held-out non-members and all
inserted members are queried. The artifact records theoretical FPR
`(1 − e^(−kn/m))^k`, empirical FPR, false positives/negatives, bit occupancy,
bits per item and query throughput. No false negatives were observed.

### Flajolet-Martin (`benchmarks/fm_bench.py`)

Per 5-minute window, compares the exact distinct source-IP count with the
FM estimate using 8/16/32 hash functions and the mean, median-of-means and
median-of-hashes estimators. The artifact reports mean/median/p95/max relative
error and example windows. Real windows hold tens of distinct IPs, where FM's
asymptotic guarantees do not apply; the large observed errors are kept.

A synthetic 100k → 1M → 10M unique-item stream is included in the same
artifact. The median-of-hashes estimator falls from ~69% to ~36% to ~8%
relative error, showing the large-cardinality behaviour; it is clearly labelled
as synthetic, not CICIDS traffic.

### DGIM (`benchmarks/dgim_bench.py`)

Replays real events, compares DGIM estimates to exact counts for windows of
64/256/1024/4096 events, and records mean/median/p95/max error, bound
violations (bound = 50%), average/max bucket count and examples. Observed mean
error ≈ 0.12–0.13 with zero bound violations.

### Scalability (`benchmarks/scalability_bench.py`)

The same aggregation (bytes, flow count, distinct destinations per source IP)
is implemented three ways:

- pandas `groupby`
- the project mapper/reducer via a local shuffle (Hadoop Streaming protocol)
- PySpark DataFrame `groupBy`

The runtime curve uses a replicated copy of the 60k-row JSONL at **60k,
350k, 700k, 1.4M and 2.8M rows**, plus a Spark partition sweep at 2.8M. The
script verifies the three engines produce identical rows before writing the
artifact. On this machine pandas is faster at every size (0.05–0.92 s), Hadoop
Streaming is 0.57–33.3 s, and Spark is 3.9–8.0 s because JVM/startup and
shuffle overhead dominate at single-node scale. The artifact states that Spark
never overtakes pandas and that this is a local
pseudo-distributed measurement, not a cluster benchmark. The partition table is
shown only if the measured spread is ≥15%; otherwise it is omitted.

### Streaming (`benchmarks/streaming_bench.py`)

Replays 60k events through Bloom → DGIM → FM, recording per-event
p50/p95/p99 latency, alerts, estimated vs exact distinct attackers, total time
and events/sec. Transport is deliberately excluded: it measures the algorithmic
path only. The meaningless alert-p95 tile was removed from the UI; the artifact
still keeps the raw alert-latency samples for inspection.

### UI

The **Benchmarks** page reads `/api/benchmarks`, which merges the five JSONs. It
shows run timestamp, CPU/RAM, all tables, bound violations and engine
consistency. If any file is missing, that panel shows its exact command.

---

## 4. Feature 3 — PageRank and relational algebra

### PageRank as MapReduce matrix–vector multiplication

The communication graph is aggregated to edge counts, then normalized into a
column-stochastic transition matrix `M`. For iteration `k`:

```
map:    for each edge u → v, emit (v, alpha * v_k[u] * M[v][u])
        emit (n, base) once, where base carries teleport + dangling mass
reduce: sum values per key -> v_{k+1}
driver: apply damping/teleport, iterate until ||v_{k+1} - v_k||_1 < 1e-6
```

Dangling nodes (no outgoing edges) are handled by redistributing their mass
uniformly. A combiner is valid for the per-node sum; the local driver performs
the same associative reduction. `pagerank_mapper.py` and `pagerank_reducer.py`
read/write the Hadoop Streaming line protocol (vector supplied via environment
variables and `-files`).

The risk model does **not** consume these global scores directly: a global
PageRank over all five days would leak test-day edges into training windows.
`risk/features.py` recomputes PageRank on an hourly graph snapshot using only
edges before the snapshot, which preserves the temporal split. The MapReduce
scores are the validated artifact, the Network table and the per-host rank on
Investigate; the risk feature is the leakage-safe snapshot equivalent.

### Validation

`tests/test_pagerank.py` builds a small graph with a dangling node and compares
the driver to `networkx.pagerank`; the artifact also records the validation on
the full graph. Last run: 5,200 nodes, 10,049 edges, 27 iterations, max absolute
difference **9.25e-08** (tolerance 1e-4).

### Relational jobs

| Job | Implementation | Validation |
|-----|----------------|------------|
| Natural join flows × threat intel | tag records `FLOW`/`INTEL` by IP (both src and dst), reduce-side join, de-duplicate sides | `tests/test_relational.py` compares the matched IP set with pandas |
| Selection | keep flows with `dst_port ∈ {22,53,80,443}` and `bytes_sent > 1000` | row-set equality vs pandas |
| Projection | `(src_ip, dst_ip)` with duplicate elimination | set equality vs pandas |
| Set ops | union/intersection/difference of daily attacker IP sets | Python set equality |

The join artifact is capped at 3,000 contacts for UI size and explicitly records
`truncated: true`; the total matched row count is kept.

---

## 5. Feature 4 — evaluation jobs

`evaluation/run_all.py` writes `artifacts/eval/*.json`; these are the numbers
shown on Overview, Alerts, Model Insights and Benchmarks.

### Temporal classifier metrics

The per-IP Random Forest + K-Means path now uses **Mon–Wed train, Thu–Fri
test** (no random split). The artifact contains the 2×2 confusion matrix,
per-class precision/recall/F1/support, class counts, PR-AUC and ROC-AUC. On the
current 60k run accuracy is 0.991 but attacker recall is **0.0**: the training
days contain only two attacker rows, so the model predicts BENIGN everywhere.
That is why the page leads with PR-AUC (0.572), ROC-AUC (0.817) and per-class
recall instead of accuracy.

### Leave-one-attack-class-out

For each class, the scaler, K-Means and Random Forest are refit without that
class. Detection is the share of held-out rows above the anomaly distance
threshold (benign P95); false alarms are measured on the remaining benign rows.
Current detection: DoS/DDoS/BruteForce/WebAttack/Infiltration 1.0, **Botnet
0.125**. The scope note says this is class-out, not temporal, and that attack
source hosts recur across days.

### Early-warning lead time

The reported threshold is chosen on **Thursday validation** benign host-windows
for a 5% target, so Friday is untouched. Its realised Friday false-alarm rate
is reported as measured. The artifact also carries a clearly-labelled oracle
threshold fitted on Friday for reference; the UI uses the validation one. For
each host attacked on Friday, the first crossing at or before the attack label
is counted. Current result: **3 of 11 hosts warned, median 40 minutes, 8
undetected, realised 11.8% Friday false alarms**. Weak, and shown as measured.

### Risk calibration and alert budget

`calibration.json` describes the risk score as a probability on Friday test
host-windows. Reliability uses fixed score ranges because the score has a large
mass at exactly 0. Current result: **Brier 0.0383**, base-rate Brier 0.0653
(**skill 0.414**), **ECE 4.8%**. The 20–40% bin predicts 29.3% but observes
96.3%; bins above 60% over-predict, so the score ranks better than it calibrates.

The alert-budget curve treats each rising edge per host as one alert, the same
rule the Alerts page uses. At the Thursday-calibrated **1.02%** threshold:
**211 alerts/day**, **94.1%** of attacked host-windows flagged, **37.5%** of
flagged windows attacked, and **11.8%** of benign windows flagged. The Overview
slider moves through the stored curve; alerts/day is a measured Friday count,
not a scaled projection.

### Detector complementarity

Per attack class and per event, the table records the fraction caught by Bloom,
DGIM spike, K-Means anomaly and Random Forest. Bloom is 1.0 for every class
because the intel list is built from attack sources; DGIM is weakest on Botnet
(0.204) and Infiltration (0.171). The artifact notes that K-Means/RF columns are
in-sample for classes present on Mon–Wed and that the sources recur.

### DGIM threshold curve

Sweeps thresholds 2–30 against flow labels and records precision, recall, F1,
TP/FP/FN and flagged events. At the default threshold 10: precision 0.945,
recall 0.887, F1 0.915. The Alerts page marks the current slider value on the
curve and shows the readout for that operating point.

### Incidents

Alerts merge when they share a source IP or a non-null community and are at
most 15 minutes apart (two matching incidents are merged too). Severity uses
the **burst peak** relative to the global alert P90/P99 and the host P90 (a
Bloom-flagged host at global P99 is CRITICAL), which gives four populated tiers
instead of every alert being MEDIUM. At threshold 10 the current run is
**471 alerts → 53 incidents** (8.89× compression), severity counts **5 critical
/ 42 high / 184 medium / 240 low**. Each incident has a JSON export.

### UI

- Overview: lead-time stats on the risk-model card, plus the risk calibration
  panel and alert-budget slider.
- Alerts: tier counts, threshold precision/recall + curve, incidents + export.
- Model Insights: confusion matrix, per-class metrics, leave-one-class-out and
  complementarity tables, SHAP surrogate fidelity.
- Benchmarks: lead-time panel and the large-scale runtime curve.

## 6. Feature 5 — polyglot storage and SHAP

### Storage roles

| Data | Access pattern | Store | Fallback |
|------|----------------|-------|----------|
| Latest risk scores, blacklist cache | key → JSON, every dashboard poll | Redis | `artifacts/storage/cache.json` |
| Events per host per day | append, read newest-first for `(host, day)` | Cassandra | JSONL per host/day |
| Alerts, explanations, reports | nested documents, query by host/time | MongoDB | JSON per collection |
| Host graph | whole-graph algorithms | NetworkX | same |

Cassandra's partition key is `(host, day)` with `ts` as the clustering column,
so a dashboard query touches exactly one partition and reads in time order.
That is the shared-nothing argument in practice: each store owns one shape of
data and can be scaled or replaced independently. `/api/storage` reports the
live backend and the failure reason for every fallback.

### SHAP method

Spark MLlib's RandomForest has no Python TreeSHAP path. `risk/train.py` saves a
scikit-learn RandomForest surrogate trained on the identical feature table and
labels. `explanations/shap_explain.py` runs `shap.TreeExplainer` on the
surrogate for the highest-risk validation/test rows, keeps the top-5 absolute
contributions, and stamps `method` and `target` into
`artifacts/risk/explanations.json`. Investigate displays these as **"Why was
this flagged?"** — with the surrogate named, never as an explanation of the
Spark model.

The script also explains the original per-IP attacker classifier from
`batch/spark_ml.py`: it fits a six-feature surrogate on
`data/processed/aggregated_features.json` and writes
`artifacts/explanations/classifier.json`. The artifact records the surrogate's
test accuracy and additivity error, and Model Insights lists the 25
highest-probability hosts with their top-5 contributions. Again the production
Spark model is not the explained object, and both UI and artifact say so.

---

## 7. Deliberate simplifications / skipped work

| Item | Status | Reason |
|------|--------|--------|
| Real Hadoop/HDFS timing | Not measured | Only a single Windows development machine; `--hadoop` path exists but no cluster was available. All PageRank/relational runs use the local driver with the same mapper/reducer protocol. |
| Neo4j graph store | Not used | NetworkX is the existing stack; adding a graph server would not change the algorithms. `GraphStore` documents the swap point. |
| Cassandra/Redis live verification | Fallback verified only | Optional drivers are not installed in the default environment; `/api/storage` reports the fallback reason. Docker Compose definitions and the schema are provided. |
| Streaming transport latency | Excluded | No Kafka/network tap; `streaming.json` measures replay through Bloom/DGIM/FM only. |
| ALS recommender | Tried, no gain | It covered 2 of 12 test hosts and hit@3 was 0.0 for ALS, popularity and content, so the UI/API were removed; training code remains in `recommender/`. |
| Risk model explainability | Surrogate | Spark MLlib has no Python TreeSHAP; the surrogate is documented in the artifact and UI. |
| Classifier explainability | Surrogate | The six-feature attacker classifier is explained through a scikit-learn surrogate; the artifact and Model Insights name it. |
| Global PageRank as a risk feature | Snapshot instead | The global MapReduce score would leak future edges; the risk model uses hourly snapshot PageRank. |
| Precision@k with empty windows | Excluded | Windows with no positives contribute no precision/recall; the count is recorded (`windows_without_positives`). |
| R visualizations (Module 6) | Replaced with React/Recharts | Consistent with the existing project and `How It Works` page. |

---

## 8. Reproducibility checklist

```bash
python convert_cicids.py --target-total 60000     # raw JSONL
python streaming/simulator.py                     # processed JSON
python batch/run_mapreduce.py                     # aggregation
python batch/spark_ml.py                          # classifier + clusters
python -m risk.train                              # risk artifacts
python -m mapreduce.run_all                       # PageRank + relational
python -m explanations.shap_explain               # SHAP
python -m evaluation.run_all                      # eval artifacts
python -m storage.backfill_timeline               # optional timeline
python -m benchmarks.run_all                      # benchmark JSONs
python -m pytest                                  # tests
```

`make all` runs the same sequence (without the optional storage backfill).
Every artifact carries `generated_at`, `generator`, `params`, `machine` and a
data summary; `artifacts/README.md` documents the contract.
