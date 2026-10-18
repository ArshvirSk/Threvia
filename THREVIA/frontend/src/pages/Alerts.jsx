import React, { useState, useMemo, useEffect } from 'react';
import { Bell, Search, ShieldAlert, Layers, Download } from 'lucide-react';
import {
  LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, Legend,
  ResponsiveContainer, ReferenceLine,
} from 'recharts';
import { useFilters } from '../context/FiltersContext';
import useThreviaData from '../hooks/useThreviaData';
import ControlsPanel from '../components/ControlsPanel';

const API_BASE = 'http://localhost:5001';
const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
const SEV_CLASS = {
  CRITICAL: 'sev-critical',
  HIGH: 'sev-high',
  MEDIUM: 'sev-medium',
  LOW: 'sev-low',
};

const pct = (value) => (value == null ? '—' : `${(Number(value) * 100).toFixed(1)}%`);

const AlertsPage = () => {
  const { filters, setFilters } = useFilters();
  const { alerts, incidents, loading } = useThreviaData();
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [evalData, setEvalData] = useState(null);

  useEffect(() => {
    fetch(`${API_BASE}/api/eval`)
      .then((res) => res.json())
      .then(setEvalData)
      .catch(() => setEvalData({ available: false, results: {} }));
  }, []);

  const severityCounts = useMemo(() => {
    const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    (alerts || []).forEach((alert) => {
      if (counts[alert.severity] != null) counts[alert.severity] += 1;
    });
    return counts;
  }, [alerts]);

  const filteredAlerts = useMemo(() => {
    if (!alerts) return [];
    return alerts.filter((alert) => {
      const matchesSearch = !search || (alert.src_ip || '').includes(search);
      const matchesSeverity = severityFilter === 'ALL' || alert.severity === severityFilter;
      return matchesSearch && matchesSeverity;
    });
  }, [alerts, search, severityFilter]);

  const thresholdCurve = evalData?.results?.threshold_curve;
  const operating = useMemo(() => {
    const curve = thresholdCurve?.curve || [];
    if (!curve.length) return null;
    return curve.reduce((best, row) => (
      Math.abs(row.threshold - filters.threshold) < Math.abs(best.threshold - filters.threshold)
        ? row : best
    ), curve[0]);
  }, [thresholdCurve, filters.threshold]);

  const exportIncident = (incident) => {
    const blob = new Blob([JSON.stringify(incident, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `${incident.id || 'incident'}-report.json`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="page">
      <header className="page-header">
        <h2>Alerts</h2>
        <p>
          DGIM decaying-window alerts, host-relative severity tiers, and incident compression.
          Every number is recomputed from the same event stream and eval artifacts.
        </p>
      </header>

      <ControlsPanel filters={filters} onChange={setFilters} />

      <div className="dashboard-grid">
        <div className="glass-panel alerts-page-panel">
          <div className="alerts-page-toolbar">
            <div className="search-input">
              <Search size={16} />
              <input
                type="text"
                placeholder="Filter by source IP..."
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
            </div>
            <div className="severity-toggle">
              {['ALL', ...SEVERITIES].map((severity) => (
                <button
                  key={severity}
                  type="button"
                  className={`chip ${severityFilter === severity ? 'chip-active' : ''}`}
                  onClick={() => setSeverityFilter(severity)}
                >
                  {severity}{severity !== 'ALL' ? ` ${severityCounts[severity]}` : ''}
                </button>
              ))}
            </div>
          </div>

          <div className="severity-summary">
            {SEVERITIES.map((severity) => (
              <div key={severity} className={`severity-card ${SEV_CLASS[severity]}`}>
                <span>{severity}</span>
                <strong>{severityCounts[severity]}</strong>
              </div>
            ))}
          </div>
          <p className="source-note">
            Severity uses the burst peak: CRITICAL is a Bloom-flagged host at the global alert P99,
            HIGH is at the global alert P90, MEDIUM is at the host's own P90, otherwise LOW.
            The raw trigger rate is shown as the alert time's first crossing, while the rate column
            shows the peak reached by that burst.
          </p>

          {loading ? (
            <p style={{ color: 'var(--text-secondary)' }}>Loading alerts...</p>
          ) : filteredAlerts.length === 0 ? (
            <div className="alerts-empty">
              <Bell size={32} color="var(--text-tertiary)" />
              <p>No anomalies match your filters</p>
            </div>
          ) : (
            <table className="alerts-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Source IP</th>
                  <th>Rate</th>
                  <th>Host P90 / P99</th>
                  <th>Severity</th>
                  <th>Message</th>
                </tr>
              </thead>
              <tbody>
                {filteredAlerts.map((alert, idx) => (
                  <tr key={idx} className={alert.severity === 'HIGH' || alert.severity === 'CRITICAL' ? 'row-high' : ''}>
                    <td>{new Date(alert.time).toLocaleString()}</td>
                    <td className="mono">{alert.src_ip}</td>
                    <td>{alert.rate}</td>
                    <td className="mono">{alert.host_p90 ?? '—'} / {alert.host_p99 ?? '—'}</td>
                    <td>
                      <span className={`severity-badge ${SEV_CLASS[alert.severity] || 'sev-low'}`}>
                        {alert.severity}
                      </span>
                    </td>
                    <td style={{ color: 'var(--text-secondary)' }}>{alert.message}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>

        <div className="glass-panel threshold-panel">
          <div className="panel-header"><ShieldAlert size={22} /> Threshold precision / recall</div>
          {!operating ? (
            <p className="source-note">Run `python -m evaluation.run_all` to produce the threshold curve.</p>
          ) : (
            <>
              <div className="insight-stats">
                <div><span>Threshold</span><strong>{operating.threshold}</strong><small>current slider</small></div>
                <div><span>Precision</span><strong>{pct(operating.precision)}</strong><small>{operating.true_positives} TP / {operating.false_positives} FP</small></div>
                <div><span>Recall</span><strong>{pct(operating.recall)}</strong><small>{operating.false_negatives} missed attack flows</small></div>
                <div><span>F1</span><strong>{pct(operating.f1)}</strong><small>against flow labels</small></div>
              </div>
              <ResponsiveContainer width="100%" height={210}>
                <LineChart data={thresholdCurve.curve} margin={{ top: 8, right: 10, left: -18, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(15,23,42,0.08)" />
                  <XAxis dataKey="threshold" tick={{ fontSize: 10 }} />
                  <YAxis tick={{ fontSize: 10 }} tickFormatter={(v) => `${(v * 100).toFixed(0)}%`} />
                  <Tooltip formatter={(v) => pct(v)} labelFormatter={(v) => `threshold ${v}`} />
                  <Legend />
                  <ReferenceLine x={operating.threshold} stroke="#e11d48" strokeDasharray="4 4" />
                  <Line type="monotone" dataKey="precision" stroke="#0284c7" strokeWidth={2} dot={false} name="precision" />
                  <Line type="monotone" dataKey="recall" stroke="#d97706" strokeWidth={2} dot={false} name="recall" />
                </LineChart>
              </ResponsiveContainer>
              <p className="source-note">
                {thresholdCurve.definition}. The operating point is the red line at the current slider threshold.
              </p>
            </>
          )}
        </div>
      </div>

      <div className="glass-panel incidents-panel">
        <div className="panel-header">
          <Layers size={22} /> Incidents
          {incidents?.summary && (
            <span className="panel-hint">
              {incidents.summary.alerts} alerts → {incidents.summary.incidents} incidents
              {incidents.summary.compression ? ` (${incidents.summary.compression}× compression)` : ''}
            </span>
          )}
        </div>
        {!incidents ? (
          <p className="source-note">Loading incidents…</p>
        ) : !incidents.available ? (
          <p className="source-note">{incidents.reason || 'No incident artifact.'}</p>
        ) : (incidents.incidents || []).length === 0 ? (
          <p className="source-note">No incidents at this threshold.</p>
        ) : (
          <div className="incident-list">
            {incidents.incidents.slice(0, 12).map((incident) => (
              <div key={incident.id} className="incident-card">
                <div className="incident-topline">
                  <div>
                    <strong>{incident.id}</strong>
                    <span className="mono incident-source">
                      {(incident.sources || [incident.source]).slice(0, 3).join(', ')}
                      {(incident.sources || []).length > 3 ? ` +${incident.sources.length - 3}` : ''}
                    </span>
                    {incident.community != null && <span className="state-badge">community {incident.community}</span>}
                    {incident.community == null && (incident.communities || []).length > 1 && (
                      <span className="state-badge">communities {(incident.communities || []).join(', ')}</span>
                    )}
                  </div>
                  <button type="button" className="reset-btn incident-export" onClick={() => exportIncident(incident)}>
                    <Download size={14} /> Export report
                  </button>
                </div>
                <div className="incident-meta">
                  <span>{new Date(incident.start).toLocaleString()} → {new Date(incident.end).toLocaleTimeString()}</span>
                  <span>{incident.alert_count} alerts</span>
                  <span>peak {incident.peak_rate}</span>
                  <span className={`severity-badge ${SEV_CLASS[incident.max_severity] || 'sev-low'}`}>{incident.max_severity}</span>
                  <span className="state-badge">stage: {incident.stage}</span>
                  <span>{incident.attack_types?.length ? incident.attack_types.join(', ') : 'BENIGN'}</span>
                </div>
                <div className="incident-hosts">
                  Hosts: {(incident.hosts || []).join(', ')}
                </div>
              </div>
            ))}
          </div>
        )}
        {incidents?.available && (incidents.incidents || []).length > 12 && (
          <p className="source-note">
            Showing the 12 highest-severity incidents of {incidents.incidents.length}; the summary counts
            cover all of them. Each incident shown has an export button.
          </p>
        )}
      </div>
    </div>
  );
};

export default AlertsPage;
