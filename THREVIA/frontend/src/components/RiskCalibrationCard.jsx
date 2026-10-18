import React, { useEffect, useMemo, useState } from 'react';
import {
  CartesianGrid, Line, LineChart, ReferenceLine, ResponsiveContainer,
  Scatter, ScatterChart, Tooltip, XAxis, YAxis, ZAxis,
} from 'recharts';
import { Gauge, ShieldCheck } from 'lucide-react';

const API_BASE = 'http://localhost:5001';

const pct = (value, digits = 1) => (
  value == null ? '—' : `${(Number(value) * 100).toFixed(digits)}%`
);
const num = (value, digits = 3) => (
  value == null ? '—' : Number(value).toFixed(digits)
);

const ReliabilityTooltip = ({ active, payload }) => {
  if (!active || !payload?.length) return null;
  const row = payload[0].payload;
  return (
    <div className="custom-tooltip">
      <strong>{pct(row.lower)}–{pct(row.upper)} predicted</strong>
      <div>{row.count.toLocaleString()} windows</div>
      <div>mean predicted {pct(row.mean_predicted, 2)}</div>
      <div>observed attack rate {pct(row.observed_rate, 2)}</div>
    </div>
  );
};

const RiskCalibrationCard = () => {
  const [evalData, setEvalData] = useState(null);
  const [selectedThreshold, setSelectedThreshold] = useState(null);

  useEffect(() => {
    fetch(`${API_BASE}/api/eval`)
      .then((res) => res.json())
      .then(setEvalData)
      .catch(() => setEvalData({ available: false, results: {} }));
  }, []);

  const data = evalData?.results?.calibration;
  const budget = data?.budget || [];
  const activeIndex = useMemo(() => {
    if (!budget.length) return 0;
    const target = selectedThreshold ?? data.default_threshold;
    let best = 0;
    let distance = Infinity;
    budget.forEach((row, index) => {
      const gap = Math.abs(row.threshold - target);
      if (gap < distance) {
        best = index;
        distance = gap;
      }
    });
    return best;
  }, [budget, selectedThreshold, data?.default_threshold]);
  const active = budget[activeIndex];
  const calibration = data?.calibration;

  return (
    <div className="glass-panel risk-calibration-panel">
      <div className="panel-header">
        <Gauge size={22} />
        Risk score calibration & alert budget
        {data && (
          <span className="panel-hint">
            {data.split} · {data.windows.toLocaleString()} host-windows · positive rate {pct(data.positive_rate)}
          </span>
        )}
      </div>

      {!evalData ? (
        <p className="risk-empty">Loading calibration artifact…</p>
      ) : !data || !active ? (
        <div className="risk-empty">
          <p>No calibration artifact yet.</p>
          <code>python -m evaluation.run_all</code>
        </div>
      ) : (
        <>
          <div className="insight-stats">
            <div>
              <span>Brier score</span>
              <strong>{num(calibration.brier_score, 4)}</strong>
              <small>base-rate Brier {num(calibration.base_brier, 4)}</small>
            </div>
            <div>
              <span>Brier skill</span>
              <strong>{num(calibration.brier_skill_score, 3)}</strong>
              <small>above the base-rate forecast</small>
            </div>
            <div>
              <span>Expected calibration error</span>
              <strong>{pct(calibration.ece)}</strong>
              <small>weighted mean |observed − predicted|</small>
            </div>
            <div>
              <span>Default threshold</span>
              <strong>{data.default_threshold}%</strong>
              <small>Thursday benign P95, no test leakage</small>
            </div>
          </div>

          <div className="risk-calibration-grid">
            <div>
              <div className="panel-header"><ShieldCheck size={18} /> Reliability diagram</div>
              <ResponsiveContainer width="100%" height={240}>
                <ScatterChart margin={{ top: 10, right: 16, bottom: 8, left: -8 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(15,23,42,0.08)" />
                  <XAxis
                    type="number"
                    dataKey="mean_predicted"
                    name="predicted"
                    domain={[0, 1]}
                    tick={{ fontSize: 10 }}
                    tickFormatter={(value) => pct(value, 0)}
                    label={{ value: 'mean predicted risk', position: 'insideBottom', offset: -2, fontSize: 10 }}
                  />
                  <YAxis
                    type="number"
                    dataKey="observed_rate"
                    name="observed"
                    domain={[0, 1]}
                    tick={{ fontSize: 10 }}
                    tickFormatter={(value) => pct(value, 0)}
                    label={{ value: 'observed attack rate', angle: -90, position: 'insideLeft', fontSize: 10 }}
                  />
                  <ZAxis type="number" dataKey="count" range={[40, 260]} />
                  <Tooltip content={<ReliabilityTooltip />} />
                  <ReferenceLine
                    segment={[{ x: 0, y: 0 }, { x: 1, y: 1 }]}
                    stroke="#94a3b8"
                    strokeDasharray="4 4"
                  />
                  <Scatter data={calibration.bins} fill="#0284c7" fillOpacity={0.75} />
                </ScatterChart>
              </ResponsiveContainer>
              <p className="source-note">
                Points above the dashed line mean the score under-predicts the attack rate; below means it
                over-predicts. Bubble size is the number of windows in that score range.
              </p>
            </div>

            <div>
              <div className="panel-header"><Gauge size={18} /> Alert budget</div>
              <div className="insight-stats">
                <div>
                  <span>Operating point</span>
                  <strong>{num(active.threshold, 2)}%</strong>
                  <small>risk score</small>
                </div>
                <div>
                  <span>Alerts / day</span>
                  <strong>{active.alerts_per_day.toLocaleString()}</strong>
                  <small>{active.alerts} rising edges on Friday</small>
                </div>
                <div>
                  <span>Attack-window recall</span>
                  <strong>{pct(active.window_recall)}</strong>
                  <small>{active.window_precision == null ? '—' : `${pct(active.window_precision)} of flagged windows attacked`}</small>
                </div>
                <div>
                  <span>Benign windows flagged</span>
                  <strong>{pct(active.benign_window_false_alarm_rate)}</strong>
                  <small>{active.flagged_windows_per_day.toLocaleString()} flagged windows/day</small>
                </div>
              </div>

              <input
                type="range"
                min="0"
                max={Math.max(budget.length - 1, 0)}
                step="1"
                value={activeIndex}
                onChange={(event) => setSelectedThreshold(budget[Number(event.target.value)].threshold)}
                aria-label="Risk alert threshold"
                aria-valuetext={`${active.threshold}%`}
                style={{ width: '100%' }}
              />

              <ResponsiveContainer width="100%" height={170}>
                <LineChart data={budget} margin={{ top: 8, right: 16, bottom: 0, left: -12 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(15,23,42,0.08)" />
                  <XAxis
                    dataKey="threshold"
                    type="number"
                    domain={[0, 100]}
                    tick={{ fontSize: 10 }}
                    tickFormatter={(value) => `${value}%`}
                  />
                  <YAxis tick={{ fontSize: 10 }} tickFormatter={(value) => value.toLocaleString()} />
                  <Tooltip
                    labelFormatter={(value) => `threshold ${value}%`}
                    formatter={(value, name) => [value.toLocaleString(), name]}
                  />
                  <ReferenceLine x={active.threshold} stroke="#e11d48" strokeDasharray="4 4" />
                  <Line
                    type="monotone"
                    dataKey="alerts_per_day"
                    name="alerts/day"
                    stroke="#0284c7"
                    strokeWidth={2}
                    dot={false}
                  />
                </LineChart>
              </ResponsiveContainer>

              <p className="source-note">
                {data.budget_definition} Recall counts attacked host-windows at or above the threshold;
                benign false alarms use Friday benign windows. The slider moves along the same artifact curve.
              </p>
            </div>
          </div>
        </>
      )}
    </div>
  );
};

export default RiskCalibrationCard;
