const implementationSteps = [
  {
    id: 1,
    title: "Overall System Design",
    moduleLabel: "Module 1 — Introduction to Big Data and Hadoop",
    description: [
      "Splits ingestion into batch and stream paths",
      "Avoids single-machine, single-pass bottlenecks",
      "Follows module framing for handling Big Data volume and velocity"
    ]
  },
  {
    id: 2,
    title: "batch/mapper.py + batch/reducer.py",
    moduleLabel: "Module 2 — Hadoop HDFS and MapReduce",
    description: [
      "Mapper emits (key, value) pairs keyed by src_ip|date",
      "Reducer aggregates per-key statistics",
      "Demonstrates relational-algebra GROUP BY using MapReduce"
    ]
  },
  {
    id: 3,
    title: "Sort-Independent Reduction",
    moduleLabel: "Module 2 — Hadoop HDFS and MapReduce",
    description: [
      "Aggregates via dictionary instead of assuming pre-sorted input",
      "Mirrors module's discussion on Hadoop shuffle/sort guarantees",
      "Highlights constraints of local MapReduce simulation"
    ]
  },
  {
    id: 4,
    title: "storage/db_client.py",
    moduleLabel: "Module 3 — NoSQL",
    description: [
      "Stores heterogeneous security events in MongoDB",
      "Fits module's document store architecture pattern",
      "Handles schema-flexible data better than relational tables"
    ]
  },
  {
    id: 5,
    title: "Scale-Out Reasoning",
    moduleLabel: "Module 3 — NoSQL",
    description: [
      "Adopts shared-nothing architecture principles",
      "Enables horizontal scaling across nodes for event ingestion",
      "Avoids single vertically-scaled relational DB bottlenecks"
    ]
  },
  {
    id: 6,
    title: "streaming/bloom_filter.py",
    moduleLabel: "Module 4 — Mining Data Streams",
    description: [
      "Seeds Bloom Filter with known-malicious IPs",
      "Achieves O(1) membership testing on incoming events",
      "Direct application of module's \"Filtering Streams\" technique"
    ]
  },
  {
    id: 7,
    title: "streaming/flajolet_martin.py",
    moduleLabel: "Module 4 — Mining Data Streams",
    description: [
      "Estimates distinct attacker IPs in real-time",
      "Operates without storing every IP in memory",
      "Direct implementation of Flajolet-Martin distinct-count algorithm"
    ]
  },
  {
    id: 8,
    title: "streaming/dgim.py",
    moduleLabel: "Module 4 — Mining Data Streams",
    description: [
      "Flags hosts crossing attack rate thresholds",
      "Evaluates recent activity using decaying windows",
      "Applies DGIM \"counting ones in a window\" concepts"
    ]
  },
  {
    id: 9,
    title: "graph/graph_analytics.py",
    moduleLabel: "Module 5 — Real-Time Big Data Models",
    description: [
      "Models network relationships as a directed graph structure",
      "Treats hosts/attackers as nodes and connections as edges",
      "Visualizes data using Force-Directed Layouts (d3-force)",
      "Highlights key actors via Graph Theory metrics (Highest Degree Node)"
    ]
  },
  {
    id: 10,
    title: "Community / Cluster Detection",
    moduleLabel: "Module 5 — Real-Time Big Data Models",
    description: [
      "Groups densely-connected nodes to surface coordinated attacks",
      "Parallels module's social-network graph clustering",
      "Applies direct discovery of communities to threat graphs"
    ]
  },
  {
    id: 11,
    title: "convert_cicids.py (pandas)",
    moduleLabel: "Module 6 — Data Analytics with R",
    description: [
      "Cleans and reshapes CICIDS2017 dataset using Python/pandas",
      "Replaces R while fulfilling module data manipulation concepts",
      "Standardizes data processing in stack's primary language"
    ]
  },
  {
    id: 12,
    title: "React / Recharts Dashboard",
    moduleLabel: "Module 6 — Data Analytics with R",
    description: [
      "Fulfills module's \"Data Visualization\" outcomes",
      "Replaces R plots with interactive web equivalents",
      "Utilizes bar charts, time-series, and graph visualizations"
    ]
  },
  {
    id: 13,
    title: "risk/ — learned risk score",
    moduleLabel: "Module 5 — Real-Time Big Data Models",
    description: [
      "Builds a host x 5-minute window feature table from graph, cluster and stream signals",
      "Trains a class-weighted Spark MLlib RandomForest with a Mon-Wed / Thu / Fri temporal split",
      "Compares against a hand-weighted heuristic and logistic regression; writes precision@k, ROC-AUC and calibration"
    ]
  },
  {
    id: 14,
    title: "mapreduce/ — PageRank and relational algebra",
    moduleLabel: "Module 2 — Hadoop HDFS and MapReduce",
    description: [
      "Runs PageRank as repeated map-reduce matrix-vector multiplication with damping and dangling-node handling",
      "Validates the result against networkx.pagerank (max absolute difference < 1e-4)",
      "Implements reduce-side join, selection, projection and set operations, each checked against pandas"
    ]
  },
  {
    id: 15,
    title: "recommender/ — tried, no gain",
    moduleLabel: "Module 5 — Real-Time Big Data Models",
    description: [
      "ALS was tried on the host x attack-type matrix but hit@3 was 0.0 versus popularity and content baselines, so it is not shown in the UI or API; the training code remains for reproducibility"
    ]
  },
  {
    id: 16,
    title: "storage/ — polyglot persistence",
    moduleLabel: "Module 3 — NoSQL",
    description: [
      "Redis for cached scores and counters, Cassandra for (host, day) timelines, MongoDB for documents",
      "Falls back to local JSON/JSONL files when Docker services are absent, and reports which backend is live",
      "Documents partition-key and shared-nothing choices in docs/storage.md"
    ]
  },
  {
    id: 17,
    title: "explanations/ — SHAP",
    moduleLabel: "Module 6 — Data Analytics with R",
    description: [
      "Explains high-risk windows with TreeSHAP on a scikit-learn surrogate trained on identical features",
      "Records the surrogate method and its hard-label agreement with the Spark predictions",
      "Shows the top-5 contributions on Investigate; classifier SHAP appears on Model Insights"
    ]
  },
  {
    id: 18,
    title: "benchmarks/ — measured evidence",
    moduleLabel: "Module 4 — Mining Data Streams",
    description: [
      "Compares Bloom false positives to the theoretical bound; reports DGIM error and bucket memory",
      "Measures FM error on real windows and a synthetic 100k-10M stream",
      "Times pandas vs Hadoop Streaming vs PySpark from 60k to 2.8M rows and records machine info"
    ]
  }
];

export default implementationSteps;
