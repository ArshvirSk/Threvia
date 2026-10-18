# Artifacts

Everything in this directory is **generated** by the pipeline. The directory is
gitignored except for this README (and `samples/` if a small fixture is ever
committed), so a fresh clone starts empty and the dashboard shows empty states
until the pipeline is run.

```
artifacts/
├── risk/
│   ├── metrics.json          # learned model + baselines + precision@k/ROC/PR
│   ├── feature_importance.json
│   ├── scores.parquet        # host × window scores (the full table)
│   ├── scores_top.json       # compact latest-window rows for the dashboard
│   ├── host_timelines.json   # per-host score history (top hosts)
│   ├── attackers.json        # decayed attack count per source IP
│   └── explanations.json     # SHAP top-5 contributions per high-risk row
├── benchmarks/
│   ├── bloom.json
│   ├── fm.json
│   ├── dgim.json
│   ├── scalability.json
│   └── streaming.json
├── eval/
│   ├── classifier_metrics.json
│   ├── leave_one_out.json
│   ├── lead_time.json
│   ├── complementarity.json
│   ├── threshold_curve.json
│   ├── calibration.json     # risk reliability bins + alert-budget curve
│   ├── incidents.json
│   └── spark_predictions.json
├── pagerank/
│   ├── scores.json           # MapReduce PageRank output
│   └── meta.json
├── relational/
│   ├── known_bad_contacts.json
│   ├── selection.json
│   ├── projection.json
│   └── set_ops.json
└── explanations/
    └── classifier.json       # SHAP top-5 for the per-IP attacker classifier
```

## Contract

Every artifact is a JSON object (or parquet file) written atomically by one
script, and carries provenance so the UI can never display a number whose
origin is unknown:

```json
{
  "meta": {
    "schema_version": 1,
    "generated_at": "2026-10-18T12:00:00+00:00",
    "generator": "risk.train",
    "params": {"sample_frac": 0.2, "window_minutes": 5},
    "rows": 3159,
    "machine": {"platform": "...", "cpu_cores": 8, "ram_gb": 16.0},
    "data": {"summary of the input"}
  },
  "...domain keys stay at the top level...": "..."
}
```

All JSON is written through `common/io_utils.write_artifact`, which stamps the
provenance block, creates the directory, and writes via a temp file + rename so
the API never reads a half-written file.

Scores/telemetry use a fixed filename plus `schema_version` rather than a
numeric suffix: the dashboard reads stable paths, and consumers can check
`schema_version` if the shape changes.
