import React, { useState } from 'react';
import { Search, ShieldAlert, ShieldCheck } from 'lucide-react';

const API_BASE = 'http://localhost:5000';

const IPInvestigator = () => {
  const [ip, setIp] = useState('');
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  const investigate = async () => {
    const target = ip.trim();
    if (!target) return;
    setLoading(true);
    setError(null);
    try {
      const res = await fetch(`${API_BASE}/api/investigate?ip=${encodeURIComponent(target)}`);
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Lookup failed');
      setResult(data);
    } catch (e) {
      setError(e.message);
      setResult(null);
    } finally {
      setLoading(false);
    }
  };

  const handleKeyDown = (e) => {
    if (e.key === 'Enter') investigate();
  };

  return (
    <div className="glass-panel investigator-container">
      <div className="panel-header">
        <Search size={24} />
        Investigate IP
      </div>

      <div className="investigator-input-row">
        <input
          type="text"
          placeholder="e.g. 172.16.0.1"
          value={ip}
          onChange={(e) => setIp(e.target.value)}
          onKeyDown={handleKeyDown}
        />
        <button type="button" onClick={investigate} disabled={loading}>
          {loading ? 'Searching...' : 'Investigate'}
        </button>
      </div>

      {error && <p className="investigator-error">{error}</p>}

      {result && (
        <div className="investigator-result">
          {!result.found ? (
            <p style={{ color: 'var(--text-secondary)' }}>No events found for this IP.</p>
          ) : (
            <>
              <div className={`verdict-badge ${result.is_known_bad ? 'verdict-bad' : 'verdict-clean'}`}>
                {result.is_known_bad ? <ShieldAlert size={16} /> : <ShieldCheck size={16} />}
                {result.is_known_bad ? 'Flagged in Bloom Filter' : 'Not in Known-Bad List'}
              </div>

              <div className="investigator-stats">
                <div>
                  <span>Total Events</span>
                  <strong>{result.total_events}</strong>
                </div>
                <div>
                  <span>Peak Attack Rate</span>
                  <strong>{result.max_attack_rate_seen}</strong>
                </div>
                {result.aggregated_record && (
                  <div>
                    <span>Batch Label</span>
                    <strong>{result.aggregated_record.label}</strong>
                  </div>
                )}
              </div>

              <div className="breakdown-row">
                {Object.entries(result.attack_type_breakdown).map(([type, count]) => (
                  <span key={type} className="breakdown-chip">
                    {type}: {count}
                  </span>
                ))}
              </div>

              {result.recent_events && result.recent_events.length > 0 && (
                <div className="investigator-table-wrap">
                  <table className="investigator-table">
                    <thead>
                      <tr>
                        <th>Time</th>
                        <th>Dst IP</th>
                        <th>Port</th>
                        <th>Protocol</th>
                        <th>Type</th>
                      </tr>
                    </thead>
                    <tbody>
                      {result.recent_events.slice(0, 10).map((ev, i) => (
                        <tr key={i}>
                          <td>{ev.timestamp}</td>
                          <td>{ev.dst_ip}</td>
                          <td>{ev.dst_port}</td>
                          <td>{ev.protocol}</td>
                          <td className={ev.attack_type !== 'BENIGN' ? 'cell-attack' : ''}>
                            {ev.attack_type}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </>
          )}
        </div>
      )}
    </div>
  );
};

export default IPInvestigator;
