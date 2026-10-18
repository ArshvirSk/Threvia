import React, { useEffect, useState } from 'react';
import { BrainCircuit, Clock3 } from 'lucide-react';

const API_BASE = 'http://localhost:5001';

const MODEL_LABELS = {
  learned: 'Learned (RF)',
  heuristic: 'Heuristic',
  logistic: 'Logistic',
};

const fmt = (value) => (value == null ? '—' : Number(value).toFixed(3));
const pct = (value) => (value == null ? '—' : `${(Number(value) * 100).toFixed(1)}%`);

const RiskMetricsCard = () => {
  const [data, setData] = useState(null);
  const [evalData, setEvalData] = useState(null);

  useEffect(() => {
    Promise.all([
      fetch(`${API_BASE}/api/risk/metrics`).then((res) => res.json()),
      fetch(`${API_BASE}/api/eval`).then((res) => res.json()),
    ])
      .then(([risk, evaluation]) => { setData(risk); setEvalData(evaluation); })
      .catch(() => setData({ available: false }));
  }, []);

  const learned = data?.evaluation?.learned?.test || {};
  const heuristic = data?.evaluation?.heuristic?.test || {};
  const lead = evalData?.results?.lead_time;
  const trainDays = data?.config?.train_days || [];
  const testDays = data?.config?.test_days || [];
  const learnedWins = [];
  const heuristicWins = [];
  if (learned.pr_auc != null && heuristic.pr_auc != null) {
    (learned.pr_auc >= heuristic.pr_auc ? learnedWins : heuristicWins).push('PR-AUC');
  }
  if (learned['precision@5'] != null && heuristic['precision@5'] != null) {
    (learned['precision@5'] >= heuristic['precision@5'] ? learnedWins : heuristicWins).push('P@5');
  }
  if (learned['precision@10'] != null && heuristic['precision@10'] != null) {
    (learned['precision@10'] >= heuristic['precision@10'] ? learnedWins : heuristicWins).push('P@10');
  }

  return (
    <div className="glass-panel risk-model-panel">
      <div className="panel-header">
        <BrainCircuit size={22} />
        Risk model vs baselines
        {data?.available && (
          <span className="panel-hint">
            train {trainDays.join(', ') || '—'} · test {testDays.join(', ') || '—'}
          </span>
        )}
      </div>

      {!data ? (
        <p className="risk-empty">Loading model metrics…</p>
      ) : !data.available ? (
        <div className="risk-empty">
          <p>No metrics artifact yet.</p>
          <code>python -m risk.train</code>
        </div>
      ) : (
        <>
          <table className="metrics-table">
            <thead>
              <tr>
                <th>Model</th>
                <th>P@5</th>
                <th>P@10</th>
                <th>PR-AUC</th>
                <th>ROC-AUC</th>
              </tr>
            </thead>
            <tbody>
              {['learned', 'heuristic', 'logistic'].map((key) => {
                const row = data.evaluation?.[key]?.test || {};
                return (
                  <tr key={key} className={key === 'learned' ? 'row-emphasis' : ''}>
                    <td>{MODEL_LABELS[key]}</td>
                    <td>{fmt(row['precision@5'])}</td>
                    <td>{fmt(row['precision@10'])}</td>
                    <td>{fmt(row.pr_auc)}</td>
                    <td>{fmt(row.roc_auc)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>

          <div className="insight-stats risk-eval-stats">
            <div>
              <span><Clock3 size={12} /> Median lead time</span>
              <strong>
                {lead?.summary?.median_lead_minutes != null
                  ? `${lead.summary.median_lead_minutes} min`
                  : '—'}
              </strong>
              <small>
                target {pct(lead?.target_false_alarm_rate)} · realised {pct(lead?.test_false_alarm_rate)}
              </small>
            </div>
            <div>
              <span>Attacked hosts warned</span>
              <strong>
                {lead?.summary
                  ? `${lead.summary.detected_before_attack}/${lead.summary.attacked_hosts}`
                  : '—'}
              </strong>
              <small>Friday test hosts</small>
            </div>
            <div>
              <span>Test false-alarm rate</span>
              <strong>{pct(lead?.test_false_alarm_rate)}</strong>
              <small>threshold {lead?.threshold ?? '—'} on the risk scale</small>
            </div>
          </div>

          <p className="source-note">
            {data.model?.backend === 'spark-mllib' ? 'Spark MLlib' : 'scikit-learn fallback'} ·
            {' '}{data.dataset?.host_window_rows?.toLocaleString()} host-windows ·
            {' '}{data.dataset?.hosts?.toLocaleString()} hosts ·
            positive rate {pct(data.dataset?.label_positive_rate)} ·
            generated {new Date(data.generated_at).toLocaleString()}.
          </p>
          <p className="source-note">
            Where the learned model wins: {learnedWins.length ? learnedWins.join(', ') : 'none on these metrics'}.
            Where it does not: {heuristicWins.length ? heuristicWins.join(', ') : 'none'}. Reported as measured;
            the heuristic is not tuned away to protect the learned model.
          </p>
        </>
      )}
    </div>
  );
};

export default RiskMetricsCard;
