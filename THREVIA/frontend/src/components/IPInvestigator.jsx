import React, { useState, useEffect } from 'react';
import { Search, ShieldAlert, ShieldCheck } from 'lucide-react';
import HostInsights from './HostInsights';

const API_BASE = 'http://localhost:5001';

const IPInvestigator = ({ initialIp = '' }) => {
  const [ip, setIp] = useState(initialIp);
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

  useEffect(() => {
    if (initialIp) {
      investigate();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialIp]);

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

              {result.bloom_filter && (
                <div className="bf-details-panel">
                  <h4>Bloom Filter Calculation</h4>
                  <div className="bf-stats-row">
                    <span><strong>Array Size (m):</strong> {result.bloom_filter.size} bits</span>
                    <span><strong>Hash Functions (k):</strong> {result.bloom_filter.hash_count}</span>
                    <span><strong>Algorithm:</strong> {result.bloom_filter.hash_algorithm}</span>
                  </div>
                  
                  <div className="bf-reasoning">
                    <strong>Bloom Filter Formulas:</strong>
                    <ul style={{ paddingLeft: '1.25rem', margin: '0.4rem 0 0 0', gap: '0.4rem', display: 'flex', flexDirection: 'column' }}>
                      <li><strong>Array Size (m):</strong> <span className="mono">m = -(n * ln(p)) / (ln(2)^2)</span></li>
                      <li><strong>Hash Count (k):</strong> <span className="mono">k = (m/n) * ln(2)</span> <i>(minimizes collisions for p={result.bloom_filter.fp_prob})</i></li>
                      <li><strong>Index Calculation:</strong> <span className="mono">h<sub>i</sub> = Hash(IP, seed=i) % m</span></li>
                    </ul>
                  </div>

                  <div className="bf-hashes-row">
                    <span>Hashes computed for <strong>{result.ip}</strong>:</span>
                    <div className="bf-hash-chips">
                      {result.bloom_filter.digests.map((hash, idx) => (
                        <span key={idx} className="bf-hash-chip">
                          h<sub>{idx+1}</sub> = {hash}
                        </span>
                      ))}
                    </div>
                  </div>
                </div>
              )}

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

      {result?.found && <HostInsights result={result} />}
    </div>
  );
};

export default IPInvestigator;
