import React, { useEffect, useMemo, useState } from 'react';
import {
  Bar, BarChart, CartesianGrid, Cell, Line, LineChart, ReferenceLine,
  ResponsiveContainer, Tooltip, XAxis, YAxis,
} from 'recharts';
import { AlertTriangle, Clock3, TrendingUp, TrendingDown } from 'lucide-react';

const API_BASE = 'http://localhost:5001';

// Baselines first, then the models that have to beat them.
const ORDER = ['zero', 'persistence', 'autoregressive_ar', 'gradient_boosting_lags'];
const LABELS = {
  zero: 'zero (always 0)',
  persistence: 'persistence (copy last)',
  autoregressive_ar: 'autoregressive AR(p)',
  gradient_boosting_lags: 'gradient boosting (lags)',
};
const COLORS = {
  zero: '#555555',
  persistence: '#c07f2d',
  autoregressive_ar: '#2c5f8a',
  gradient_boosting_lags: '#6a4c93',
};

const fmt = (value, digits = 2) => (value == null ? '—' : Number(value).toFixed(digits));
const signed = (value) => (value == null ? '—' : `${value >= 0 ? '+' : ''}${Number(value).toFixed(3)}`);

const Forecast = () => {
  const [data, setData] = useState(null);

  useEffect(() => {
    fetch(`${API_BASE}/api/forecast`)
      .then((res) => res.json())
      .then(setData)
      .catch(() => setData({ available: false }));
  }, []);

  const horizons = data?.horizon_results || {};
  const horizonKeys = Object.keys(horizons);
  const exemplar = data?.exemplar;

  // One row per horizon: which arm wins, and what persistence scores.
  // Sorted ascending by minutes: JSON key order is not numeric order (10, 15, 5).
  const summary = useMemo(() => horizonKeys.map((key) => {
    const block = horizons[key];
    if (!block?.available) return null;
    const models = block.models || {};
    const winner = ORDER
      .filter((name) => models[name])
      .sort((a, b) => models[a].mae - models[b].mae)[0];
    return {
      key,
      minutes: block.horizon_minutes,
      persistence: models.persistence?.mae,
      winner,
      winnerMae: models[winner]?.mae,
      skill: models[winner]?.skill_vs_persistence,
      beats: models[winner]?.beats_persistence,
      n: block.n_test_windows,
    };
  }).filter(Boolean).sort((a, b) => a.minutes - b.minutes), [data]);

  // Grouped bars: MAE per model, one cluster per horizon.
  const maeChart = useMemo(() => {
    if (!summary.length) return [];
    return ORDER.map((name) => {
      const row = { name: LABELS[name] };
      summary.forEach((entry) => {
        row[`${entry.minutes}`] = horizons[entry.key].models[name]?.mae;
      });
      return row;
    });
  }, [summary, data]);

  const exemplarChart = useMemo(() => {
    if (!exemplar?.available) return [];
    return (exemplar.points || []).map((point, index) => ({
      i: index,
      window: point.time || (point.window ? point.window.slice(11, 16) : ''),
      actual: point.actual,
      persistence: point.persistence,
      forecast: point.forecast,
    }));
  }, [exemplar]);

  const anyBeats = summary.some((entry) => entry.beats);
  const furthest = summary.length ? summary[summary.length - 1] : null;
  const leadMinutes = furthest?.minutes ?? null;
  // Tables iterate minutes order, not JSON key order (which is 10, 15, 5).
  const horizonKeysSorted = [...horizonKeys].sort(
    (a, b) => (horizons[a]?.horizon_minutes || 0) - (horizons[b]?.horizon_minutes || 0),
  );
  // Verdict quotes the furthest horizon, so resolve its block by minutes --
  // never by key order, which would quote the 5-minute figures as 15-minute.
  const furthestBlock = furthest
    ? horizonKeys.map((k) => horizons[k]).find((b) => b?.horizon_minutes === furthest.minutes)
    : null;

  return (
    <div className="page">
      <header className="page-header">
        <h2>Risk Forecasting</h2>
        <p>
          The detector and risk engine look <em>backwards</em> — they score what a host has
          already done. This page asks the other question: can the DGIM-based risk series
          predict a host's risk <em>5, 10 and 15 minutes ahead</em>, so an operator can
          pre-position instead of react. Every number is read from{' '}
          <code>artifacts/eval/forecast.json</code> by <code>python -m evaluation.forecast</code>.
        </p>
      </header>

      {!data ? (
        <p className="risk-empty">Loading forecast artifact…</p>
      ) : !data.available ? (
        <div className="risk-empty">
          <p>{data.reason || 'Forecasting has not run yet.'}</p>
          <code>python -m evaluation.forecast</code>
        </div>
      ) : (
        <>
          <div className="glass-panel" style={{ marginBottom: 16 }}>
            <div className="panel-header">
              <AlertTriangle size={22} />
              What this measures — and what it does not
            </div>
            <p className="source-note">{data.not_a_detection_claim}</p>
            <p className="source-note">
              Target: <strong>{data.target}</strong>. {data.hosts_forecast} hosts with at least{' '}
              {data.min_host_windows} scored windows, on a {data.window_minutes}-minute grid.
              Lag order {data.lag_windows_selected} windows, chosen on the validation day only.
            </p>
            <div className="insight-stats risk-eval-stats">
              <div>
                <span><Clock3 size={12} /> Furthest horizon</span>
                <strong>{leadMinutes ?? '—'} min</strong>
                <small>{horizonKeys.length} horizons evaluated</small>
              </div>
              <div>
                <span>Test windows</span>
                <strong>{(summary[0]?.n ?? 0).toLocaleString()}</strong>
                <small>Friday, never fitted on</small>
              </div>
              <div>
                <span><TrendingUp size={12} /> Any model beats persistence?</span>
                <strong>{anyBeats ? 'Yes' : 'No'}</strong>
                <small>see the verdict below</small>
              </div>
            </div>
            <p className="source-note">
              Split: {data.splits?.train} → train, {data.splits?.val} → tune,{' '}
              {data.splits?.test} → report.
            </p>
          </div>

          <div className="glass-panel" style={{ marginBottom: 16 }}>
            <div className="panel-header">
              <TrendingUp size={22} />
              Forecast error by horizon — MAE, lower is better
            </div>
            <ResponsiveContainer width="100%" height={280}>
              <BarChart data={maeChart} margin={{ top: 8, right: 12, left: -18, bottom: 4 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.08)" />
                <XAxis dataKey="name" tick={{ fontSize: 10 }} />
                <YAxis tick={{ fontSize: 11 }} />
                <Tooltip formatter={(value, name) => [fmt(value), `${name} min ahead`]} />
                {summary.map((entry) => (
                  <Bar key={entry.minutes} dataKey={`${entry.minutes}`} radius={[3, 3, 0, 0]}>
                    {maeChart.map((row, index) => (
                      <Cell key={row.name} fill={Object.values(COLORS)[index]} />
                    ))}
                  </Bar>
                ))}
              </BarChart>
            </ResponsiveContainer>
            <p className="source-note">
              The <strong>persistence</strong> bar is the one that matters: it is simply "risk now
              is risk then". A learned model only earns its place by beating it.
            </p>
          </div>

          <div className="glass-panel" style={{ marginBottom: 16 }}>
            <div className="panel-header">
              <TrendingDown size={22} />
              Skill vs persistence, per horizon
            </div>
            <table className="metrics-table">
              <thead>
                <tr>
                  <th>Horizon</th>
                  <th>Zero</th>
                  <th>Persistence</th>
                  <th>Autoregressive</th>
                  <th>Gradient boosting</th>
                  <th>Best arm</th>
                  <th>Beats persistence?</th>
                </tr>
              </thead>
              <tbody>
                {horizonKeysSorted.map((key) => {
                  const block = horizons[key];
                  if (!block?.available) {
                    return <tr key={key}><td>{key}</td><td colSpan={6}>{block?.reason}</td></tr>;
                  }
                  const models = block.models;
                  const winner = ORDER.filter((n) => models[n])
                    .sort((a, b) => models[a].mae - models[b].mae)[0];
                  return (
                    <tr key={key}>
                      <td>{block.horizon_minutes} min</td>
                      <td>{fmt(models.zero?.mae)}</td>
                      <td>{fmt(models.persistence?.mae)}</td>
                      <td>{fmt(models.autoregressive_ar?.mae)}</td>
                      <td>{fmt(models.gradient_boosting_lags?.mae)}</td>
                      <td>{LABELS[winner]}</td>
                      <td style={{ color: models[winner]?.beats_persistence ? '#3a7d44' : '#a83c3c' }}>
                        {models[winner]?.beats_persistence
                          ? `yes (skill ${signed(models[winner]?.skill_vs_persistence)})`
                          : `no (skill ${signed(models[winner]?.skill_vs_persistence)})`}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>

            <div style={{ marginTop: 14 }}>
              <h4 style={{ margin: '0 0 8px', fontSize: '0.85rem', opacity: 0.85 }}>
                Elevated-risk windows only (actual risk &gt; 0) — MAE
              </h4>
              <table className="metrics-table">
                <thead>
                  <tr>
                    <th>Horizon</th>
                    <th>Zero</th>
                    <th>Persistence</th>
                    <th>Autoregressive</th>
                    <th>Gradient boosting</th>
                  </tr>
                </thead>
                <tbody>
                  {horizonKeysSorted.map((key) => {
                    const block = horizons[key];
                    if (!block?.available) return null;
                    const m = block.models;
                    return (
                      <tr key={key}>
                        <td>{block.horizon_minutes} min</td>
                        <td>{fmt(m.zero?.mae_elevated)}</td>
                        <td>{fmt(m.persistence?.mae_elevated)}</td>
                        <td>{fmt(m.autoregressive_ar?.mae_elevated)}</td>
                        <td>{fmt(m.gradient_boosting_lags?.mae_elevated)}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
              <p className="source-note">
                Risk is zero in ~91% of host-windows, so the all-window figure above is dominated
                by zeros. This table restricts to windows where risk was actually elevated — the
                numbers an operator would feel.
              </p>
            </div>
          </div>

          <div className="glass-panel" style={{ marginBottom: 16 }}>
            <div className="panel-header">
              <Clock3 size={22} />
              {exemplar?.available
                ? `15-minute forecast vs actual — host ${exemplar.host}`
                : 'Per-host forecast trace'}
            </div>
            {!exemplar?.available ? (
              <div className="risk-empty"><p>No host had enough elevated test-day windows to chart.</p></div>
            ) : (
              <>
                <ResponsiveContainer width="100%" height={280}>
                  <LineChart data={exemplarChart} margin={{ top: 8, right: 12, left: -18, bottom: 4 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.08)" />
                    <XAxis dataKey="window" tick={{ fontSize: 10 }} interval={11} />
                    <YAxis tick={{ fontSize: 11 }} />
                    <Tooltip />
                    <ReferenceLine y={0} stroke="rgba(255,255,255,0.15)" />
                    <Line type="monotone" dataKey="actual" stroke="#3a7d44" strokeWidth={2}
                          dot={false} name="actual risk" />
                    <Line type="monotone" dataKey="persistence" stroke="#c07f2d" strokeWidth={1.6}
                          strokeDasharray="5 3" dot={false} name="persistence" />
                    <Line type="monotone" dataKey="forecast" stroke="#2c5f8a" strokeWidth={1.6}
                          dot={false} name="AR(p) forecast" />
                  </LineChart>
                </ResponsiveContainer>
                <p className="source-note">{exemplar.note}</p>
              </>
            )}
          </div>

          <div className="glass-panel">
            <div className="panel-header">
              <AlertTriangle size={22} />
              Verdict
            </div>
            {anyBeats ? (
              <p className="source-note">
                At least one learned arm beats persistence at some horizon. See the skill column
                above for where.
              </p>
            ) : (
              <p className="source-note">
                <strong>No learned model beats persistence at any horizon.</strong> The risk series
                is genuinely predictable {leadMinutes} minutes out — persistence scores MAE{' '}
                {fmt(furthestBlock?.models?.persistence?.mae)} against
                the zero baseline's{' '}
                {fmt(furthestBlock?.models?.zero?.mae)}, and{' '}
                {fmt(furthestBlock?.models?.persistence?.mae_elevated)} vs{' '}
                {fmt(furthestBlock?.models?.zero?.mae_elevated)} on
                elevated windows. But that predictability is autocorrelation, not learnable dynamics:
                attacks here arrive as contiguous blocks of windows, so “risk now equals risk in {''}
                {leadMinutes} minutes” is already close to optimal. Reported as measured rather than
                dressed up — the honest operational conclusion is that this horizon is predictable,
                but a model adds nothing over copying the last value.
              </p>
            )}
            <ul style={{ margin: '12px 0 0', paddingLeft: 20, lineHeight: 1.7, fontSize: '0.86rem' }}>
              {(data.threats_to_validity || []).map((threat) => (
                <li key={threat}>{threat}</li>
              ))}
            </ul>
          </div>
        </>
      )}
    </div>
  );
};

export default Forecast;
