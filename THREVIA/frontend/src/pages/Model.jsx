import React, { useState, useEffect } from 'react';
import { BrainCircuit, RefreshCw, TrendingUp, ShieldQuestion, Layers } from 'lucide-react';
import { BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, Cell } from 'recharts';

const API_BASE = 'http://localhost:5001';

const fmt = (value, digits = 3) => (value == null ? '—' : Number(value).toFixed(digits));
const pct = (value) => (value == null ? '—' : `${(Number(value) * 100).toFixed(1)}%`);

const Model = () => {
  const [metrics, setMetrics] = useState(null);
  const [classifierExplain, setClassifierExplain] = useState(null);
  const [evalData, setEvalData] = useState(null);
  const [training, setTraining] = useState(false);
  const [error, setError] = useState(null);

  useEffect(() => {
    fetch(`${API_BASE}/api/model`)
      .then((res) => res.json())
      .then((data) => { if (data.trained) setMetrics(data); })
      .catch(() => {});
    fetch(`${API_BASE}/api/classifier/explanations`)
      .then((res) => res.json())
      .then(setClassifierExplain)
      .catch(() => setClassifierExplain({ available: false }));
    fetch(`${API_BASE}/api/eval`)
      .then((res) => res.json())
      .then(setEvalData)
      .catch(() => setEvalData({ available: false, results: {} }));
  }, []);

  const trainModel = async () => {
    setTraining(true);
    setError(null);
    try {
      const res = await fetch(`${API_BASE}/api/train`, { method: 'POST' });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Training failed');
      setMetrics(data);
    } catch (e) {
      setError(e.message);
    } finally {
      setTraining(false);
    }
  };

  const importanceData = metrics?.feature_importance
    ? Object.entries(metrics.feature_importance).map(([name, value]) => ({ name, value }))
    : [];

  const clusterData = metrics?.cluster_counts
    ? Object.entries(metrics.cluster_counts)
        .sort(([a], [b]) => Number(a) - Number(b))
        .map(([cluster, count]) => ({ name: `Cluster ${cluster}`, count }))
    : [];

  const cm = metrics?.confusion_matrix;
  const perClass = metrics?.per_class || [];
  const leaveOneOut = evalData?.results?.leave_one_out;
  const complementarity = evalData?.results?.complementarity;
  const fidelity = classifierExplain?.surrogate_fidelity;

  return (
    <div className="page">
      <header className="page-header">
        <h2>Model Insights</h2>
        <p>
          Random Forest classification + K-Means anomaly clustering on aggregated per-IP features.
          The interactive retrain uses the temporal Mon–Wed / Thu–Fri split, not a random split.
        </p>
      </header>

      <div className="glass-panel model-train-panel">
        <div>
          <h3>Train / Refresh Model</h3>
          <p className="model-train-note">
            Runs a lightweight scikit-learn Random Forest + K-Means pass over
            data/processed/aggregated_features.json and writes the same
            artifacts/eval/classifier_metrics.json the page reads on load.
            batch/spark_ml.py remains the distributed Spark path.
          </p>
        </div>
        <button className="train-btn" onClick={trainModel} disabled={training}>
          <RefreshCw size={16} className={training ? 'spin-icon' : ''} />
          {training ? 'Training...' : 'Train Model'}
        </button>
      </div>

      {error && <p className="investigator-error">{error}</p>}

      {!metrics ? (
        <p style={{ color: 'var(--text-secondary)' }}>No model trained yet. Click "Train Model" to run one.</p>
      ) : (
        <>
          <div className="metrics-grid">
            <div className="glass-panel metric-card">
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span className="metric-title">Accuracy</span>
                <TrendingUp size={20} color="var(--accent-success)" />
              </div>
              <span className="metric-value">{pct(metrics.accuracy)}</span>
            </div>
            <div className="glass-panel metric-card">
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span className="metric-title">PR-AUC</span>
                <TrendingUp size={20} color="var(--accent-warning)" />
              </div>
              <span className="metric-value">{fmt(metrics.pr_auc)}</span>
            </div>
            <div className="glass-panel metric-card">
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span className="metric-title">ROC-AUC</span>
                <TrendingUp size={20} color="var(--accent-primary)" />
              </div>
              <span className="metric-value">{fmt(metrics.roc_auc)}</span>
            </div>
            <div className="glass-panel metric-card">
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span className="metric-title">Weighted F1</span>
                <BrainCircuit size={20} color="var(--accent-purple)" />
              </div>
              <span className="metric-value">{pct(metrics.f1_score)}</span>
            </div>
            <div className="glass-panel metric-card">
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span className="metric-title">Silhouette (K-Means)</span>
                <Layers size={20} color="var(--accent-purple)" />
              </div>
              <span className="metric-value">{metrics.silhouette_score ?? '—'}</span>
            </div>
            <div className="glass-panel metric-card">
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span className="metric-title">Aggregated rows</span>
              </div>
              <span className="metric-value">{metrics.sample_count?.toLocaleString()}</span>
            </div>
          </div>

          <p className="source-note">
            {metrics.imbalance_note || 'Class imbalance note unavailable.'}{' '}
            Split: {metrics.split?.method || '—'} · train {metrics.split?.train_rows?.toLocaleString() ?? '—'} rows,
            test {metrics.split?.test_rows?.toLocaleString() ?? '—'} rows.
          </p>

          <div className="dashboard-grid">
            <div className="glass-panel benchmark-panel">
              <div className="panel-header"><ShieldQuestion size={22} /> Confusion matrix (test)</div>
              {!cm ? (
                <p className="source-note">No confusion matrix artifact.</p>
              ) : (
                <table className="benchmark-table model-cm">
                  <thead>
                    <tr><th>actual \ predicted</th><th>BENIGN</th><th>attacker</th></tr>
                  </thead>
                  <tbody>
                    <tr><th>BENIGN</th><td className="num">{cm.tn}</td><td className="num">{cm.fp}</td></tr>
                    <tr><th>attacker</th><td className="num">{cm.fn}</td><td className="num">{cm.tp}</td></tr>
                  </tbody>
                </table>
              )}
              <table className="benchmark-table" style={{ marginTop: '1rem' }}>
                <thead>
                  <tr><th>Class</th><th>Precision</th><th>Recall</th><th>F1</th><th>Support</th></tr>
                </thead>
                <tbody>
                  {perClass.map((row) => (
                    <tr key={row.class}>
                      <td>{row.class}</td>
                      <td className="num">{fmt(row.precision)}</td>
                      <td className="num">{fmt(row.recall)}</td>
                      <td className="num">{fmt(row.f1)}</td>
                      <td className="num">{row.support}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <p className="source-note">
                Class counts — train: BENIGN {metrics.class_counts?.train?.BENIGN ?? '—'},
                attacker {metrics.class_counts?.train?.attacker ?? '—'};
                test: BENIGN {metrics.class_counts?.test?.BENIGN ?? '—'},
                attacker {metrics.class_counts?.test?.attacker ?? '—'}.
              </p>
            </div>

            <div className="glass-panel benchmark-panel">
              <div className="panel-header"><BrainCircuit size={22} /> Classifier explanations (SHAP)</div>
              {!classifierExplain ? (
                <p className="benchmark-note">Loading classifier explanations…</p>
              ) : !classifierExplain.available ? (
                <div className="risk-empty">
                  <p>No classifier explanation artifact yet.</p>
                  <code>python -m explanations.shap_explain</code>
                </div>
              ) : (
                <>
                  <p className="benchmark-note">
                    {classifierExplain.method} · target {classifierExplain.target}.
                  </p>
                  <div className="insight-stats">
                    <div>
                      <span>Surrogate accuracy</span>
                      <strong>{pct(classifierExplain.surrogate_accuracy)}</strong>
                      <small>temporal test rows</small>
                    </div>
                    <div>
                      <span>Surrogate ↔ Spark agreement</span>
                      <strong>
                        {fidelity?.available ? pct(fidelity.hard_label_agreement) : '—'}
                      </strong>
                      <small>
                        {fidelity?.available
                          ? `${fidelity.rows_compared} rows · MAE ${fmt(fidelity.mean_absolute_probability_error, 4)}`
                          : fidelity?.reason || 'Spark predictions not available'}
                      </small>
                    </div>
                  </div>
                  <p className="source-note">
                    Fidelity compares hard labels from the surrogate and the Spark MLlib model on the same
                    temporal test rows. It is not the surrogate's accuracy against ground truth.
                  </p>
                  <table className="mini-table">
                    <thead>
                      <tr><th>Host</th><th>P(attacker)</th><th>Top contributions</th></tr>
                    </thead>
                    <tbody>
                      {(classifierExplain.alerts || []).slice(0, 10).map((alert, index) => (
                        <tr key={`${alert.host}-${index}`}>
                          <td className="mono">{alert.host}</td>
                          <td>{Number(alert.prediction).toFixed(3)}</td>
                          <td>
                            {alert.contributions.map((item) => (
                              <span key={item.feature} className="contribution-chip">
                                {item.feature} ({item.shap >= 0 ? '+' : ''}{Number(item.shap).toFixed(2)})
                              </span>
                            ))}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                  <p className="source-note">
                    {classifierExplain.model_note} Max additivity error{' '}
                    {Number(classifierExplain.validation?.max_additivity_error).toExponential(2)}.
                  </p>
                </>
              )}
            </div>
          </div>

          <div className="dashboard-grid">
            <div className="glass-panel benchmark-panel-wide">
              <div className="panel-header"><ShieldQuestion size={22} /> Unseen attacks: leave-one-class-out</div>
              {!leaveOneOut ? (
                <p className="source-note">Run `python -m evaluation.run_all` to produce this table.</p>
              ) : (
                <>
                  <p className="benchmark-note">
                    For each class, the scaler, K-Means and classifier are refit without it. Detection is the
                    share of held-out rows above the anomaly distance threshold; false alarms are measured on
                    benign rows at the same 5% target.
                  </p>
                  <table className="benchmark-table">
                    <thead>
                      <tr><th>Class held out</th><th>Rows</th><th>Hosts</th><th>Anomaly detection</th><th>Benign FA</th><th>Classifier detection</th></tr>
                    </thead>
                    <tbody>
                      {(leaveOneOut.results || []).map((row) => (
                        <tr key={row.class}>
                          <td>{row.class}</td>
                          <td className="num">{row.held_out_rows}</td>
                          <td className="num">{row.held_out_hosts}</td>
                          <td className="num">{pct(row.detection_rate)}</td>
                          <td className="num">{pct(row.false_alarm_rate_benign)}</td>
                          <td className="num">{pct(row.classifier_detection_rate)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                  <p className="source-note">
                    {leaveOneOut.scope} Rows and hosts are shown per class: where they are 1, the rate is a
                    single observation, not a stable estimate.
                  </p>
                </>
              )}
            </div>
          </div>

          <div className="dashboard-grid">
            <div className="glass-panel benchmark-panel-wide">
              <div className="panel-header"><Layers size={22} /> Detector complementarity</div>
              {!complementarity ? (
                <p className="source-note">Run `python -m evaluation.run_all` to produce this table.</p>
              ) : (
                <>
                  <table className="benchmark-table">
                    <thead>
                      <tr><th>Attack class</th><th>Events</th><th>Bloom</th><th>DGIM spike</th><th>K-Means anomaly</th><th>Random Forest</th></tr>
                    </thead>
                    <tbody>
                      {(complementarity.results || []).map((row) => (
                        <tr key={row.class}>
                          <td>{row.class}{row.in_sample ? ' *' : ''}</td>
                          <td className="num">{row.events.toLocaleString()}</td>
                          <td className="num">{pct(row.bloom)}</td>
                          <td className="num">{pct(row.dgim)}</td>
                          <td className="num">{pct(row.kmeans)}</td>
                          <td className="num">{pct(row.random_forest)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                  <p className="source-note">
                    * class occurs on a training day, so its model columns are in-sample. {complementarity.scope}
                  </p>
                </>
              )}
            </div>
          </div>

          <div className="dashboard-grid">
            {importanceData.length > 0 && (
              <div className="glass-panel attack-dist-container">
                <div className="panel-header">
                  <BrainCircuit size={22} />
                  Feature Importance
                </div>
                <div style={{ height: '280px', width: '100%' }}>
                  <ResponsiveContainer>
                    <BarChart data={importanceData} layout="vertical" margin={{ left: 40 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.05)" horizontal={false} />
                      <XAxis type="number" stroke="var(--text-secondary)" tick={{ fill: 'var(--text-secondary)', fontSize: 11 }} />
                      <YAxis type="category" dataKey="name" stroke="var(--text-secondary)" tick={{ fill: 'var(--text-secondary)', fontSize: 11 }} width={120} />
                      <Tooltip contentStyle={{ backgroundColor: 'var(--panel-bg-solid)', border: '1px solid var(--panel-border)', borderRadius: '8px', color: 'var(--text-primary)' }} />
                      <Bar dataKey="value" fill="var(--accent-primary)" radius={[0, 4, 4, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>
            )}

            {clusterData.length > 0 && (
              <div className="glass-panel traffic-chart-container">
                <div className="panel-header">
                  <BrainCircuit size={22} />
                  Cluster Distribution
                </div>
                <div style={{ height: '280px', width: '100%' }}>
                  <ResponsiveContainer>
                    <BarChart data={clusterData}>
                      <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.05)" vertical={false} />
                      <XAxis dataKey="name" stroke="var(--text-secondary)" tick={{ fill: 'var(--text-secondary)', fontSize: 11 }} />
                      <YAxis stroke="var(--text-secondary)" tick={{ fill: 'var(--text-secondary)', fontSize: 11 }} />
                      <Tooltip contentStyle={{ backgroundColor: 'var(--panel-bg-solid)', border: '1px solid var(--panel-border)', borderRadius: '8px', color: 'var(--text-primary)' }} />
                      <Bar dataKey="count" radius={[4, 4, 0, 0]}>
                        {clusterData.map((_, i) => (
                          <Cell key={i} fill={['#38bdf8', '#a855f7', '#f59e0b', '#f43f5e'][i % 4]} />
                        ))}
                      </Bar>
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
};

export default Model;
