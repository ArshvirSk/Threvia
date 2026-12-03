<!-- Banner: add docs/banner.png here -->

<h1 align="center">THREVIA</h1>

<p align="center">Threat Recognition, Evaluation and Visualisation — a big-data analytics stack that ingests CICIDS2017 network flows, runs batch, streaming and graph analytics, and serves the results in a forensics dashboard.</p>

<p align="center">
  <img alt="Python" src="https://img.shields.io/badge/Python-3.11-3776AB?logo=python&logoColor=white" />
  <img alt="PySpark" src="https://img.shields.io/badge/PySpark-3.5-E25A1C?logo=apachespark&logoColor=white" />
  <img alt="Flask" src="https://img.shields.io/badge/Flask-3-000000?logo=flask&logoColor=white" />
  <img alt="React" src="https://img.shields.io/badge/React_+_Vite-Dashboard-61DAFB?logo=react&logoColor=white" />
  <img alt="Docker" src="https://img.shields.io/badge/Docker-optional-2496ED?logo=docker&logoColor=white" />
</p>

## What is THREVIA?

Security teams get flow records, not answers. THREVIA takes CICIDS2017 flow data and walks it through the classic big-data toolchain — a MapReduce aggregation, a Spark MLlib classifier, streaming sketches (Bloom filter, DGIM, Flajolet-Martin) and graph PageRank — then folds the results into per-host risk scores, incidents and forensic drill-downs. A Flask API serves the artifacts and a React dashboard renders them, so every number on screen traces back to a file the pipeline wrote.

This was built as the CSC702 Big Data Analytics mini project (CSL702 laboratory) at St. Francis Institute of Technology, University of Mumbai.

## Screenshots

| Overview and risk radar | Alerts |
| --- | --- |
| ![Overview](docs/screenshots/01-overview.jpg) | ![Alerts](docs/screenshots/02-alerts.jpg) |

| Investigate a host | Model insights |
| --- | --- |
| ![Investigate](docs/screenshots/03-investigate.jpg) | ![Model insights](docs/screenshots/04-model-insights.jpg) |

![Network and PageRank view](docs/screenshots/05-network.jpg)

## Features

### Implemented

| Area | What it does | Where |
| --- | --- | --- |
| Flow ingestion | Converts CICIDS2017 CSVs into a JSONL flow corpus (`--target-total` controls size) | `THREVIA/convert_cicids.py` |
| MapReduce batch | Mapper → shuffle → reducer aggregation of per-(src_ip, day) features, runnable locally or over Hadoop Streaming | `THREVIA/batch/` |
| Spark classification | Spark MLlib classifier with metrics written to artifacts | `THREVIA/batch/spark_ml.py` |
| Streaming sketches | Bloom filter for seen-flow membership, DGIM for windowed counts, Flajolet-Martin for distinct estimates | `THREVIA/streaming/` |
| Learned risk scoring | Spark MLlib per-host risk score, current stage and attacker/target split | `THREVIA/risk/` |
| Graph analytics | MapReduce PageRank plus relational-algebra jobs over the host graph | `THREVIA/mapreduce/`, `THREVIA/graph/` |
| Explainability | SHAP `TreeExplainer` on the sklearn surrogate, degrading gracefully if SHAP is absent | `THREVIA/explanations/` |
| Evaluation | Temporal splits, lead time, unseen-attack handling, calibration, incident grouping | `THREVIA/evaluation/` |
| Benchmarks | Benchmark evidence for the big-data components, shown on a dashboard page | `THREVIA/benchmarks/` |
| Polyglot storage | Redis/Cassandra/MongoDB backends with an automatic local file fallback | `THREVIA/storage/` |
| API + dashboard | Flask API on `:5001`, React/Vite dashboard on `:5173`, with an extra Streamlit dashboard | `THREVIA/api/`, `THREVIA/frontend/`, `THREVIA/dashboard/` |
| Tests | Ten pytest modules covering Bloom, DGIM, PageRank, relational joins, risk leakage and storage | `THREVIA/tests/` |

### Status / Roadmap

- **The CICIDS2017 CSVs are not in the repository.** `convert_cicids.py` expects them locally, so a fresh clone cannot rebuild `data/raw/network_traffic.json` without downloading the dataset.
- **Docker backends are optional.** Without Redis/Cassandra/MongoDB the storage abstraction reports `file-fallback` and reads local JSON/JSONL, which is the documented default.
- The ALS recommender is noted in `THREVIA/README.md` as the one partly decorative surface; treat its output as illustrative.
- The Makefile targets assume a bash shell. On Windows, run the same Python entry points directly (below) instead of `make`.

## Architecture

```
Threvia/
├─ THREVIA/                 # the analytics package + apps
│  ├─ convert_cicids.py     # CICIDS2017 CSVs → data/raw/network_traffic.json
│  ├─ batch/                # mapper, reducer, run_mapreduce, spark_ml
│  ├─ streaming/            # simulator, Bloom, DGIM, Flajolet-Martin
│  ├─ risk/                 # Spark MLlib per-host risk model
│  ├─ mapreduce/ , graph/   # PageRank and graph analytics
│  ├─ explanations/         # SHAP explanations
│  ├─ evaluation/           # lead time, calibration, incidents
│  ├─ benchmarks/           # component benchmarks
│  ├─ storage/              # Redis/Cassandra/MongoDB + file fallback
│  ├─ api/                  # Flask API (:5001)
│  ├─ frontend/             # React + Vite dashboard (:5173)
│  ├─ dashboard/            # Streamlit dashboard
│  ├─ tests/                # pytest suite
│  └─ Makefile
├─ data/                    # generated corpora
├─ images/                  # report figures and UI captures
├─ docs/screenshots/        # screenshots used in this README
├─ report.tex / report.pdf  # project report
└─ make_report_figures.py, capture_shots.py
```

```mermaid
flowchart TD
    C[CICIDS2017 CSVs] --> CV[convert_cicids.py]
    CV --> RAW[data/raw/network_traffic.json]
    RAW --> ST[streaming simulator<br/>Bloom / DGIM / FM]
    RAW --> MR[batch MapReduce]
    MR --> SP[Spark MLlib classifier]
    ST --> ART[artifacts/**]
    SP --> ART
    RAW --> RK[risk model]
    RK --> ART
    MR --> PR[MapReduce PageRank]
    PR --> ART
    ART --> SH[SHAP explanations]
    ART --> EV[evaluation: lead time, incidents]
    SH --> API[Flask API :5001]
    EV --> API
    API --> UI[React dashboard :5173]
```

## Tech stack

| Layer | Choice |
| --- | --- |
| Processing | PySpark 3.5 (MLlib), custom MapReduce mapper/reducer, NetworkX 3.2 |
| Streaming | Bloom filter (`mmh3`), DGIM, Flajolet-Martin |
| ML & explainability | scikit-learn 1.4, SHAP 0.44 (TreeExplainer) |
| Storage | Redis / Cassandra / MongoDB via `pymongo`, with a local file fallback |
| API | Flask 3 + flask-cors |
| UI | React + Vite (main dashboard), Streamlit 1.31 (secondary) |
| Tooling | pytest 8.3, Docker Compose (optional), Makefile |
| Runtime | Python 3.11, Node 18+, Java 17 |

## Setup

### Prerequisites

- Python 3.11
- Node.js 18+
- Java 17 (PySpark)
- Docker only if you want the real Redis/Cassandra/MongoDB backends
- The CICIDS2017 dataset, if you want to rebuild the flow corpus

### Install

```bash
git clone https://github.com/ArshvirSk/Threvia.git
cd Threvia/THREVIA
python -m venv .venv
.venv/Scripts/activate        # Windows; source .venv/bin/activate elsewhere
pip install -r requirements.txt
cd frontend && npm install && cd ..
```

```powershell
git clone https://github.com/ArshvirSk/Threvia.git
Set-Location Threvia\THREVIA
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Set-Location frontend; npm install; Set-Location ..
```

### Run the pipeline

With `make` (bash):

```bash
python convert_cicids.py --target-total 60000
make all          # pipeline + risk + pagerank + SHAP + eval + benchmarks + tests
make api          # Flask on http://127.0.0.1:5001
make ui           # Vite on http://127.0.0.1:5173
```

Without `make` (Windows-friendly — these are the same commands the Makefile runs):

```powershell
python convert_cicids.py --target-total 60000
python streaming/simulator.py
python batch/run_mapreduce.py --sample-frac 1.0
python batch/spark_ml.py
python -m risk.train
python -m mapreduce.run_all
python -m recommender.train
python -m explanations.shap_explain
python -m evaluation.run_all
python -m benchmarks.run_all
python -m pytest
python api/app.py                     # API on :5001
Set-Location frontend; npm run dev    # dashboard on :5173
```

Optional storage backends:

```bash
docker compose up -d
python -m storage.backfill_timeline
```

### Environment variables

No API keys are required. Optional backends are configured through `docker-compose.yml`; without them `storage/abstraction.py` reports `file-fallback` and uses local files.

## API

The Flask API in `THREVIA/api/` exposes the dashboard's data: alerts and incidents from `evaluation/incidents.py`, per-host risk timelines, graph/PageRank data, Bloom-filter membership insights, SHAP explanations and a `/api/storage` status endpoint. Run it with `python api/app.py` and browse `http://127.0.0.1:5001`.

## Testing

```bash
python -m pytest          # from THREVIA/
```

Ten test modules under `THREVIA/tests/` cover Bloom filter behaviour, DGIM windows, PageRank math, relational joins, risk-metric leakage guards, explanations, recommender and storage. The suite was not run while writing this README (it needs the PySpark stack installed); run it locally to confirm.

## Team

B.E. Computer Engineering, St. Francis Institute of Technology — CSC702 Big Data Analytics:

- Arshvir Singh Kalsi (Roll 65)
- Viraj Prabhu (Roll 55)
- Ghrani Poojari (Roll 54)

Guide: Ms. Prapti Sawant

## License

No license file is present in this repository.

---

Built by [Arshvir Singh Kalsi](https://github.com/ArshvirSk)
