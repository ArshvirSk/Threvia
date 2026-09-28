import React, { useState, useEffect } from 'react';
import { BrainCircuit, RefreshCw, TrendingUp } from 'lucide-react';
import { BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, Cell } from 'recharts';

const API_BASE = 'http://localhost:5001';

const Model = () => {
  const [metrics, setMetrics] = useState(null);
  const [training, setTraining] = useState(false);
  const [error, setError] = useState(null);

  useEffect(() => {
    fetch(`${API_BASE}/api/model`)
      .then((res) => res.json())
      .then((data) => { if (data.trained) setMetrics(data); })
      .catch(() => {});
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
    ? Object.entries(metrics.cluster_counts).map(([cluster, count]) => ({ name: `Cluster ${cluster}`, count }))
    : [];

  return (
    <div className="page">
      <header className="page-header">
        <h2>Model Insights</h2>
        <p>Random Forest classification + K-Means anomaly clustering on aggregated per-IP features</p>
      </header>

      <div className="glass-panel model-train-panel">
        <div>
          <h3>Train / Refresh Model</h3>
          <p className="model-train-note">
            Runs a lightweight scikit-learn Random Forest + K-Means pass over
            data/processed/aggregated_features.json. This is the interactive
            demo path; batch/spark_ml.py remains the documented distributed
            (Spark) training pipeline for the report.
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
              <span className="metric-value">
                {metrics.accuracy != null ? `${(metrics.accuracy * 100).toFixed(1)}%` : 'N/A'}
              </span>
            </div>
            <div className="glass-panel metric-card">
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span className="metric-title">F1 Score</span>
                <BrainCircuit size={20} color="var(--accent-primary)" />
              </div>
              <span className="metric-value">{metrics.f1_score != null ? metrics.f1_score : 'N/A'}</span>
            </div>
            <div className="glass-panel metric-card">
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span className="metric-title">Silhouette (K-Means)</span>
                <BrainCircuit size={20} color="var(--accent-purple)" />
              </div>
              <span className="metric-value">{metrics.silhouette_score != null ? metrics.silhouette_score : 'N/A'}</span>
            </div>
            <div className="glass-panel metric-card">
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span className="metric-title">Training Samples</span>
              </div>
              <span className="metric-value">{metrics.sample_count?.toLocaleString()}</span>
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
