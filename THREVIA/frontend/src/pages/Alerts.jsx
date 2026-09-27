import React, { useState, useMemo } from 'react';
import { Bell, Search } from 'lucide-react';
import { useFilters } from '../context/FiltersContext';
import useThreviaData from '../hooks/useThreviaData';
import ControlsPanel from '../components/ControlsPanel';

const AlertsPage = () => {
  const { filters, setFilters } = useFilters();
  const { alerts, loading } = useThreviaData();
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState('ALL');

  const filteredAlerts = useMemo(() => {
    if (!alerts) return [];
    return alerts.filter((a) => {
      const matchesSearch = !search || (a.src_ip || '').includes(search);
      const matchesSeverity = severityFilter === 'ALL' || a.severity === severityFilter;
      return matchesSearch && matchesSeverity;
    });
  }, [alerts, search, severityFilter]);

  return (
    <div className="page">
      <header className="page-header">
        <h2>Alerts</h2>
        <p>DGIM decaying-window spike alerts, recomputed live against your sensitivity threshold</p>
      </header>

      <ControlsPanel filters={filters} onChange={setFilters} />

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
            {['ALL', 'HIGH', 'MEDIUM'].map((s) => (
              <button
                key={s}
                type="button"
                className={`chip ${severityFilter === s ? 'chip-active' : ''}`}
                onClick={() => setSeverityFilter(s)}
              >
                {s}
              </button>
            ))}
          </div>
        </div>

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
                <th>Severity</th>
                <th>Message</th>
              </tr>
            </thead>
            <tbody>
              {filteredAlerts.map((alert, idx) => (
                <tr key={idx} className={alert.severity === 'HIGH' ? 'row-high' : ''}>
                  <td>{new Date(alert.time).toLocaleString()}</td>
                  <td className="mono">{alert.src_ip}</td>
                  <td>{alert.rate}</td>
                  <td>
                    <span className={`severity-badge ${alert.severity === 'HIGH' ? 'sev-high' : 'sev-medium'}`}>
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
    </div>
  );
};

export default AlertsPage;
