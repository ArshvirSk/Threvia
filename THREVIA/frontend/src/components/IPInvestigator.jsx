import React, { useState, useEffect } from 'react';
import { Search, ShieldAlert, ShieldCheck } from 'lucide-react';
import HostInsights from './HostInsights';

const API_BASE = 'http://localhost:5001';

const PRESET_IPS = [
  {
    category: 'Attackers & Compromised Hosts',
    type: 'attack',
    icon: ShieldAlert,
    ips: [
      { ip: '172.16.0.1', label: 'Multi-Vector Attacker', desc: 'DoS, PortScan, BruteForce (28k events)' },
      { ip: '192.168.10.8', label: 'Infiltration / Botnet', desc: 'Internal infected host (3.1k events)' },
      { ip: '192.168.10.5', label: 'Compromised Botnet Host', desc: 'Active botnet traffic (2.3k events)' },
      { ip: '205.174.165.73', label: 'External C2 Server', desc: 'Command & Control server (688 events)' },
      { ip: '192.168.10.14', label: 'Botnet Client', desc: 'Malware worker (2.1k events)' },
    ],
  },
  {
    category: 'Benign Internal Hosts',
    type: 'benign',
    icon: ShieldCheck,
    ips: [
      { ip: '192.168.10.3', label: 'DNS Server', desc: 'High PageRank, 4.3k clean events' },
      { ip: '192.168.10.50', label: 'Web Server', desc: '1.1k clean HTTP/HTTPS flows' },
      { ip: '192.168.10.25', label: 'Client Workstation', desc: '1.4k regular workstation flows' },
      { ip: '192.168.10.51', label: 'Database Host', desc: '965 clean database queries' },
    ],
  },
];

const IPInvestigator = ({ initialIp = '' }) => {
  const [ip, setIp] = useState(initialIp);
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  const investigate = async (targetIp) => {
    const target = (targetIp !== undefined ? targetIp : ip).trim();
    if (!target) return;
    if (targetIp !== undefined) {
      setIp(target);
    }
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
      investigate(initialIp);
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
        <button type="button" onClick={() => investigate()} disabled={loading}>
          {loading ? 'Searching...' : 'Investigate'}
        </button>
      </div>

      <div className="quick-presets-panel">
        <div className="quick-presets-title">
          <span>Quick Select Targets:</span>
          <span className="quick-presets-hint">Click an IP to load Bloom filter verdict & event history</span>
        </div>

        <div className="quick-presets-groups">
          {PRESET_IPS.map((group) => (
            <div key={group.category} className={`quick-preset-group group-${group.type}`}>
              <div className="preset-group-header">
                <group.icon size={14} />
                <span>{group.category}</span>
              </div>
              <div className="preset-chips">
                {group.ips.map((item) => {
                  const isActive = ip.trim() === item.ip;
                  return (
                    <button
                      key={item.ip}
                      type="button"
                      className={`preset-chip chip-${group.type} ${isActive ? 'active' : ''}`}
                      onClick={() => investigate(item.ip)}
                      title={`${item.label} — ${item.desc}`}
                    >
                      <span className="chip-ip mono">{item.ip}</span>
                      <span className="chip-label">{item.label}</span>
                    </button>
                  );
                })}
              </div>
            </div>
          ))}
        </div>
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
