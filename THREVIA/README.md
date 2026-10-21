# THREVIA — Big Data threat analytics

THREVIA is a local, pseudo-distributed cybersecurity analytics stack built for
the University of Mumbai **CSC702 Big Data Analytics** course and **CSL702**
laboratory. It ingests CICIDS2017 flow records, runs batch (MapReduce / Spark),
streaming (Bloom, DGIM, Flajolet-Martin) and graph analytics, and serves a React
dashboard from a Flask API.

Every number shown in the dashboard is read from `artifacts/**/*.json` produced
by code, or computed by the API from the event stream. Removed features are not
kept as decorative UI; the one exception is the ALS note at the end of this file.

| # | Feature | Code | Dashboard |
|---|---------|------|-----------|
| 1 | Learned per-host risk score, current stage, target/attacker split | `risk/` (Spark MLlib) | Overview → Risk Radar; Investigate → risk timeline |
| 2 | Benchmark evidence for the big-data components | `benchmarks/` | **Benchmarks** page |
| 3 | MapReduce PageRank + relational algebra | `mapreduce/` | Network → PageRank; Investigate → known-bad contacts |
| 4 | Temporal evaluation, lead time, unseen attacks, incidents | `evaluation/` | Overview, Alerts, Model Insights, Benchmarks |
| 5 | Polyglot storage + SHAP explanations | `storage/`, `explanations/` | Investigate; Model Insights |

---

## Quick start

Requirements: **Python 3.11**, **Node 18+**, **Java 17** (Spark), and
**Docker** only if you want the real Redis / Cassandra / MongoDB backends.

```bash
python -m venv .venv
.venv/Scripts/activate          # Windows; source .venv/bin/activate on Linux/macOS
pip install -r requirements.txt
cd frontend && npm install && cd ..

python convert_cicids.py --target-total 60000
make all

make api     # Flask on http://127.0.0.1:5001
make ui      # Vite on http://127.0.0.1:5173
```

`make help` lists every target. `make all` runs the pipeline, risk model,
PageRank/relational jobs, SHAP explanations, evaluation jobs, benchmarks and
tests. Optional storage backends:

```bash
docker compose up -d
python -m storage.backfill_timeline
curl http://127.0.0.1:5001/api/storage
```

Without Docker the app still works: `storage/abstraction.py` reports
`file-fallback` and uses local JSON/JSONL files.

---

## Data flow

```
CICIDS2017 CSVs
  └─ convert_cicids.py ──► data/raw/network_traffic.json (60k flow records)
        │
        ├─ streaming/simulator.py ──► data/processed/{alerts,aggregated_features,local_db}.json
        │     Bloom filter, DGIM, Flajolet-Martin
        │
        ├─ batch/run_mapreduce.py ──► aggregated per-(src_ip, day) features
        │     mapper → shuffle → reducer (local pipe or Hadoop Streaming)
        │
        ├─ batch/spark_ml.py ──► Spark classifier predictions + metrics
        │
        └─ risk/, mapreduce/, explanations/, evaluation/, benchmarks/
              └─► artifacts/**  ──►  Flask API (api/)  ──►  React dashboard
```

`common/io_utils.py` owns artifact paths, JSONL loading and provenance
(`generated_at`, `generator`, `params`, `machine`, `data`). Every artifact is
written atomically, so the API never reads a half-written file.

---

## Feature 1 — Learned risk score and Risk Radar

**Purpose.** Score every host for the *next* 5-minute window using behaviour
learned from earlier days, not a hand-tuned formula.

```bash
python -m risk.train --sample-frac 1.0 --window-minutes 5
# or: make risk
```

`risk/features.py` builds a host × window table with 34 features: K-Means
cluster id/distance/high-risk flag, graph degree, snapshot PageRank, sampled
betweenness, Louvain community size and attack fraction, hops to known-bad
hosts, infection exposure, DGIM counts/trend, FM distinct peers, previous attack
counts, and flow summaries.

`risk/labels.py` defines `label_next = 1` when the host is the source **or**
destination of a non-BENIGN flow in window `t+1`. `risk/train.py` fits a
class-weighted Spark MLlib RandomForest with a strict temporal split:
**Mon–Wed train, Thursday validation, Friday test**. No random split. The
heuristic and logistic baselines are scored from the same rows.

Graph features use hourly snapshots built only from edges before each snapshot;
`tests/test_risk_leakage.py` asserts that adding future events cannot change a
past feature row.

**Artifacts.** `artifacts/risk/metrics.json`, `feature_importance.json`,
`scores.parquet`, `scores_top.json`, `host_timelines.json`, `attackers.json`,
`feature_table.parquet`, `surrogate.joblib`.

**Dashboard.**
- **Overview → Risk Radar** is split into **Likely targets** (internal
  `192.168.10.x` hosts that are not Bloom-flagged) and **Active attacker
  watchlist** (external or flagged source IPs ranked by an exponentially
  decayed attack count). An attacker is never presented as a target risk.
- **Investigate** shows the risk timeline, the rule-derived current stage, and
  SHAP contributions for the latest scored window. Stage is a plain label rule,
  not a sequence model.

**Measured result (Friday test, 60k events).** Learned **P@5 0.720, P@10 0.431,
PR-AUC 0.802, ROC-AUC 0.962**; heuristic **0.532 / 0.445 / 0.563 / 0.930**;
logistic **0.348 / 0.287 / 0.162 / 0.633**. The learned model wins PR-AUC and
P@5; the heuristic still wins P@10. Both facts are shown on the card.

**Early warning.** `evaluation/lead_time.py` sets the threshold on **Thursday
validation benign host-windows** (5% target, no test leakage) and measures how
many windows before each Friday host's first attack the score crossed it. On
the current run: **3 of 11 attacked hosts warned**, median **40 minutes** for
those warned, 8 undetected, with a realised **11.8% false-alarm rate on Friday
benign windows** — above the 5% target because the validation and test score
distributions differ. The artifact also reports an explicitly-labelled oracle
threshold fitted on Friday (5.0% realised, median 5 minutes); the UI uses the
validation threshold. This is deliberately weak and is not tuned away.

---

## Feature 2 — Benchmarks

```bash
python -m benchmarks.run_all
# or: make benchmarks
```

Five scripts write `artifacts/benchmarks/<name>.json`:

| File | Measures |
|------|----------|
| `bloom.json` | Empirical false-positive rate vs `(1 − e^(−kn/m))^k`, false negatives, occupancy, throughput |
| `fm.json` | Real 5-minute-window FM estimates plus a synthetic 100k → 10M distinct-item curve |
| `dgim.json` | Sliding-window estimate error vs the 50% bound, bucket memory |
| `scalability.json` | pandas vs Hadoop Streaming vs PySpark at 60k, 350k, 700k, 1.4M and 2.8M rows; partition sweep at the largest size |
| `streaming.json` | Bloom → DGIM → FM replay throughput and per-event p50/p95/p99 |

The scalability benchmark uses a **replicated copy** of the 60k JSONL up to
2.8M rows (same row distribution, repeated rows; the artifact says so). The
Spark-partition table is rendered only
when the measured spread exceeds 15%; the current run has a 16.2% spread
(5.94s at 1 partition to 5.12s at 8), so the table is shown, with the caveat
that the effect is small. The run also states plainly that **Spark never overtakes pandas on this
single machine**; Spark pays JVM/startup and shuffle overhead that only
amortises on a cluster.

The FM real-data bars stay as measured (tens of distinct hosts per window). The
synthetic curve shows the median-of-hashes estimator falling from ~69% error at
100k to ~8% at 10M, which is the large-cardinality regime FM is designed for.

---

## Feature 3 — MapReduce PageRank + relational algebra

```bash
python -m mapreduce.run_all --sample-frac 1.0
# or: make pagerank
```

One power iteration is a map-reduce matrix–vector product: map emits
`alpha · v[u] · M[v][u]` partial products, reduce sums each row, then damping,
teleport and dangling mass are applied. `mapreduce/pagerank_mapper.py` and
`pagerank_reducer.py` speak the Hadoop Streaming protocol; `pagerank.py` can run
the same protocol locally. `tests/test_pagerank.py` compares against
`networkx.pagerank`.

Relational jobs in `mapreduce/relational.py` implement a reduce-side natural
join against threat intel, selection, projection with duplicate elimination, and
set union/intersection/difference. Each is checked against pandas in
`tests/test_relational.py`.

**Artifacts.** `artifacts/pagerank/scores.json`,
`artifacts/relational/{known_bad_contacts,selection,projection,set_ops}.json`.

**Dashboard.** Network → top PageRank hosts and the NetworkX validation error;
Investigate → per-host rank/percentile and known-bad contacts. Global
MapReduce PageRank is **not** fed into the risk model because it would leak
future edges; risk uses the hourly snapshot PageRank instead.

---

## Feature 4 — Evaluation: unseen attacks, lead time, incidents

```bash
python -m evaluation.run_all
# or: make eval
```

This package writes `artifacts/eval/*.json` and is included in `make all`:

| Artifact | What it answers |
|----------|-----------------|
| `classifier_metrics.json` | Temporal confusion matrix, per-class precision/recall/F1, PR-AUC, ROC-AUC, class counts |
| `leave_one_out.json` | For each attack class, refit K-Means + Random Forest without it and measure held-out detection at 5% benign false alarms |
| `lead_time.json` | Early-warning lead time with the threshold calibrated on Thursday validation; realised Friday false alarms are reported |
| `complementarity.json` | Fraction of each attack class caught by Bloom, DGIM spike, K-Means anomaly and Random Forest |
| `threshold_curve.json` | DGIM precision/recall vs threshold, with the operating point marked |
| `calibration.json` | Risk-score reliability bins (Brier, ECE) and a rising-edge alert-budget curve per threshold |
| `incidents.json` | Alerts merged by source/community and ≤15-minute gaps, with compression and severity counts |

**Alerts page.** Severity is no longer “everything MEDIUM”. Alerts fire on the
rising edge; severity uses the **burst peak** against the global alert P90/P99
and the host's own P90, with a Bloom-flagged host at global P99 as CRITICAL. The
page shows counts per tier, a precision/recall readout for the current slider
from `threshold_curve.json`, and an Incidents section with per-incident JSON
export. The current run is **471 alerts → 53 incidents** (8.89×) at threshold 10,
with severity counts CRITICAL 5, HIGH 42, MEDIUM 184, LOW 240. Incidents merge
on a shared source IP or community within a 15-minute gap.

**Risk calibration and alert budget.** Overview adds a reliability diagram and a
budget slider, both read from `calibration.json`. On Friday test windows the
score has **Brier 0.0383** vs **0.0653** for the base-rate forecast (skill
**0.414**) and **ECE 4.8%**. It under-predicts the 20–40% band (29.3% predicted
vs 96.3% observed) and over-predicts above 60%, so it ranks better than it
calibrates. The budget uses one rising edge per host: at the Thursday-calibrated
**1.02%** threshold that is **211 alerts/day**, **94.1% attack-window recall**,
**37.5%** of flagged windows attacked, and **11.8%** of benign windows flagged.

**Model Insights.** Accuracy is shown with PR-AUC, ROC-AUC, a confusion matrix,
per-class precision/recall/F1, class counts and an explicit imbalance note. A
leave-one-class-out table and a detector-complementarity table sit below it. The
classifier SHAP artifact also reports **surrogate ↔ Spark hard-label agreement**
(`surrogate_fidelity`), not just surrogate accuracy.

---

## Feature 5 — Polyglot storage and SHAP

### Storage

`storage/abstraction.py` exposes `Cache`, `DocumentStore`, `TimelineStore` and
`GraphStore`. Redis is used when reachable, Cassandra for the
`(host, day) → ts` timeline, MongoDB for documents and NetworkX for the graph.
Each backend is probed once; failures downgrade to local files and are reported
by `/api/storage`.

```bash
docker compose up -d
python -m storage.backfill_timeline --limit 5000 --hosts 50
```

Schema and partition-key rationale: [docs/storage.md](docs/storage.md).

### SHAP

```bash
python -m explanations.shap_explain
# or: make explanations
```

The production risk model is Spark MLlib, which has no Python TreeSHAP path.
`risk/train.py` fits a scikit-learn RandomForest **surrogate** on the identical
features/labels and saves it as `artifacts/risk/surrogate.joblib`. SHAP
`TreeExplainer` explains that surrogate; the artifact records the method so the
UI never presents it as a Spark-model explanation. The classifier surrogate is
trained on the temporal Mon–Wed / Thu–Fri split and reports its agreement with
the saved Spark predictions (`artifacts/eval/spark_predictions.json`).

---

## Tests

```bash
make tests          # pytest
```

Coverage includes Bloom/FM/DGIM correctness and bounds, PageRank vs NetworkX,
relational algebra vs pandas, leakage guards, recommender metrics, storage
fallbacks and SHAP shape handling. Spark-backed training is exercised by the
pipeline itself.

---

## Repository layout

```
THREVIA/
├── api/               Flask API: event routes + artifact routes
├── batch/             local/Hadoop Streaming aggregation + Spark ML
├── benchmarks/        five benchmark scripts + run_all
├── common/            artifact provenance and JSONL helpers
├── convert_cicids.py  CICIDS2017 → JSONL
├── evaluation/        temporal metrics, lead time, incidents, complementarity
├── explanations/      TreeSHAP on the sklearn surrogate
├── frontend/          React + Vite dashboard
├── graph/             NetworkX graph and Louvain communities
├── mapreduce/         PageRank + relational-algebra jobs
├── recommender/       ALS training code (removed from the product UI)
├── risk/              features, labels, model, current-stage rule
├── storage/           polyglot abstraction + fallback
├── streaming/         Bloom, DGIM, Flajolet-Martin, simulator
├── tests/             pytest suite
├── artifacts/         generated outputs (gitignored, README committed)
├── docs/              FEATURES.md, storage.md
└── docker-compose.yml MongoDB / Redis / Cassandra
```

---

## Known limits and simplifications

- **Global MapReduce PageRank is not a risk feature.** It uses the full graph,
  so feeding it into a window would leak future edges; risk uses snapshot
  PageRank instead.
- **Pseudo-distributed only.** Spark runs `local[2]`; the Hadoop path is
  available with `python batch/run_mapreduce.py --hadoop`, but committed timings
  come from the local mapper→shuffle→reducer pipe. No real HDFS cluster was
  available.
- **Large-scale benchmark is replicated, not raw CICIDS.** It repeats the 60k
  rows to reach 2.8M; the row distribution is unchanged and the artifact says so.
- **FM is weak on tiny windows.** Real windows hold tens of hosts; the synthetic
  curve is the large-cardinality evidence, not a replacement for the real bars.
- **Lead time is weak.** Only 3 of 11 attacked hosts were warned before their
  first attack using the Thursday-calibrated threshold, at a realised 11.8%
  Friday false-alarm rate; the UI reports that, not a tuned success story.
- **Classifier recall is 0 on the temporal test.** The training days contain only
  two attacker rows, so the classifier predicts BENIGN everywhere; PR-AUC and
  per-class recall expose this instead of hiding it behind 99% accuracy.
- **SHAP explains a surrogate**, not the Spark model. Fidelity is reported.
- **Storage fallbacks are file-based.** They preserve access patterns for the
  demo, not Cassandra/Redis durability or concurrency guarantees.
- **ALS was tried and removed:** hit@3 was 0.0 for ALS, popularity and content on
  the aligned subset, so it is not shown in the UI or served by the API.
