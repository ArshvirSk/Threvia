# THREVIA — Methodology, Benchmark Notes & Technical Reference

> This document collects the in-depth technical explanations, algorithmic formulas, evaluation notes, and experimental observations previously embedded directly in the dashboard UI.

---

## 1. Streaming Analytics & Probabilistic Algorithms

### 1.1 Bloom Filter Calculation & Theoretical Bounds
- **Role**: O(1) membership testing on incoming network events to match against known-malicious threat intelligence IPs.
- **Formulas**:
  - **Optimal Bit Array Size ($m$)**:
    $$m = -\frac{n \cdot \ln(p)}{(\ln 2)^2}$$
    where $n$ is the number of inserted elements and $p$ is the desired false-positive probability.
  - **Optimal Hash Count ($k$)**:
    $$k = \frac{m}{n} \cdot \ln 2$$
    which minimizes false-positive collisions for probability $p$.
  - **Hash Index Calculation**:
    $$h_i = \text{Hash}(\text{IP}, \text{seed}=i) \pmod m$$
  - **Theoretical False Positive Rate**:
    $$P(\text{FP}) = \left(1 - e^{-kn/m}\right)^k$$
- **Benchmark Notes**:
  - Benchmarked across $n \in \{1k, 5k, 20k\}$ with 20,000 held-out non-members each.
  - Exactly zero false negatives observed across all configurations (critical requirement for threat screening).

### 1.2 Flajolet-Martin (FM) Distinct Count
- **Role**: Real-time estimation of distinct active attackers without storing entire IP sets in memory.
- **Estimators**:
  - Canonical FM: $E = \frac{2^{\text{mean}(R)}}{\phi}$ where $\phi \approx 0.77351$.
  - Median-of-means: Registers partitioned into groups to suppress register variance.
  - Median-of-hashes: Takes the median across independent registers.
- **Empirical Observation on CICIDS2017**:
  - In short 5-minute operational windows, traffic contains only tens of unique hosts. Because FM’s asymptotic error bounds apply to large cardinalities ($N \gg 10^4$), small-window estimates are inherently noisy (~60% relative error).
  - Synthetic scaling tests on streams from $100\text{k} \to 10\text{M}$ distinct elements demonstrate the theoretical error decay down to $<8\%$.

### 1.3 DGIM (Datar-Gionis-Indyk-Motwani) Algorithm
- **Role**: Counting 1-bits (attack flows) over sliding windows of size $N$ in $O(\log^2 N)$ space.
- **Error Guarantee**: Theoretical relative error is strictly bounded by $50\%$.
- **Empirical Observation**: Evaluated on windows of 64 to 4,096 events over 60,000 real flows; observed mean relative error is ~12–13% with zero bound violations.

---

## 2. Batch Processing, MapReduce & PageRank

### 2.1 MapReduce Feature Extraction
- **Protocol**: Hadoop Streaming standard (`stdin` $\to$ `stdout`).
- **Composite Key**: `(src_ip|date)` composite keys prevent minority attack classes from being erased by daily majority voting.
- **Execution Modes**: Tested locally via Unix sort pipes and cluster-ready via `batch/run_mapreduce.py --hadoop`.

### 2.2 Iterative PageRank Matrix-Vector Multiplication
- **Formulation**:
  $$v_{k+1} = \alpha M v_k + \frac{1 - \alpha + \alpha \cdot \text{dangling\_mass}}{N}$$
- **Parameters**: Damping factor $\alpha = 0.85$, L1 convergence tolerance $\epsilon = 10^{-6}$.
- **Validation**: Verified against `networkx.pagerank()` with max absolute difference $< 10^{-4}$.

### 2.3 Scalability Benchmark Notes
- **Scaling Curve**: Evaluated across 60k, 350k, 700k, 1.4M, and 2.8M rows using replicated traffic.
- **Single-Node Behavior**: On a single workstation, pandas executes in single-threaded optimized C and outperforms Spark due to PySpark JVM startup and IPC serialization overhead. Spark's architectural benefits amortize on distributed multi-node clusters.

---

## 3. Machine Learning & Model Evaluation

### 3.1 Strict Temporal Split (Mon–Wed Train, Thu Val, Fri Test)
- Standard random cross-validation leaks temporal graph structure and host behavior patterns across time.
- THREVIA enforces a strict chronological split:
  - **Train**: Monday–Wednesday flows.
  - **Validation**: Thursday flows (used for threshold calibration).
  - **Test**: Friday flows (held out completely until final scoring).
- **Leakage Prevention**: Hourly graph snapshots strictly use edges timestamped prior to window $t$.

### 3.2 Evaluation Metrics & Class Imbalance
- Because attacker instances in enterprise networks are rare (severe class imbalance), standard accuracy ($>99\%$) is misleading.
- Primary evaluation emphasizes **PR-AUC (Precision-Recall Area Under Curve)**, **ROC-AUC**, and **Precision@k ($k \in \{5, 10, 20\}$)**.

### 3.3 Explainable AI (TreeSHAP Surrogate)
- Spark MLlib lacks a native Python TreeSHAP implementation.
- THREVIA trains an identical scikit-learn surrogate Random Forest on identical features and labels, running `shap.TreeExplainer` on the surrogate.
- Surrogate fidelity (hard-label agreement with the Spark model) is continuously verified and recorded.

---

## 4. Forecasting & Time-Series Dynamics

### 4.1 Predictive Horizon & Lag Selection
- Evaluated on a 5-minute window grid using autoregressive models against a naive **Persistence Baseline** ("risk at $t+h$ equals risk at $t$").

### 4.2 Findings on Autoregressive Predictability
- On network intrusion traces, attack bursts occur in contiguous time blocks.
- Consequently, while elevated risk is predictable 15–45 minutes in advance, the persistence baseline achieves near-optimal MAE, meaning learned sequence models capture autocorrelation rather than complex non-linear lag transitions.

---

## 5. Storage Architecture & Incident Aggregation

### 5.1 Incident Compression
- Raw streaming alerts fire whenever a host's decayed attack count exceeds a threshold.
- Alert correlation groups alerts sharing the same source IP or community graph cluster within a 15-minute window.
- Compresses hundreds of disjoint alerts by ~8.9× into actionable incident investigations with severity tiers (CRITICAL, HIGH, MEDIUM, LOW).

### 5.2 Polyglot Persistence Roles
- **Redis**: Low-latency cache for real-time risk scores and blacklist lookups.
- **Cassandra**: Time-series partition key `((host, day), ts)` for ordered event inspection.
- **MongoDB**: Document collection store for alert incidents and SHAP explanation vectors.
- **Local Fallback**: Automatically degrades to partitioned JSON/JSONL when Docker services are offline.
