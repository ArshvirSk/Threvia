import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Crosshair, Radar, ShieldAlert, Siren } from 'lucide-react';

const API_BASE = 'http://localhost:5001';

const FEATURE_LABELS = {
  prev_attack_flows: 'Recent attack involvement',
  prev_attack_classes: 'Recent attack variety',
  community_attack_frac: 'Community attack share',
  infection_exposure: 'Exposed to flagged peers',
  cluster_distance: 'Distance from cluster centroid',
  cluster_is_high_risk: 'High-risk cluster member',
  cluster: 'Cluster membership',
  flows_total: 'Traffic volume',
  pagerank: 'Graph influence (PageRank)',
  betweenness: 'Betweenness centrality',
  dgim_count: 'Recent activity (DGIM)',
  dgim_trend: 'Activity trend',
  fm_distinct_peers: 'Distinct peers (FM)',
  hops_to_known_bad: 'Hops to known-bad host',
  known_bad: 'Known-bad list hit',
  community_size: 'Community size',
  out_degree: 'Out-degree',
  in_degree: 'In-degree',
  avg_duration: 'Mean flow duration',
};

const riskTone = (risk) => {
  if (risk >= 60) return 'risk-high';
  if (risk >= 30) return 'risk-medium';
  return 'risk-low';
};

const shortTime = (value) => {
  if (!value) return '—';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
};

const RiskRadar = () => {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    let cancelled = false;
    const load = () => {
      fetch(`${API_BASE}/api/risk/radar?limit=5`)
        .then((res) => res.json())
        .then((payload) => { if (!cancelled) setData(payload); })
        .catch(() => { if (!cancelled) setError('Could not reach the API on :5001'); });
    };
    load();
    const interval = setInterval(load, 30000);
    return () => { cancelled = true; clearInterval(interval); };
  }, []);

  return (
    <div className="glass-panel risk-radar-panel">
      <div className="panel-header">
        <Radar size={22} />
        Risk Radar
        {data?.available && (
          <span className="panel-hint">
            peak likely-target risk in the last {data.radar_window_minutes} min · scored{' '}
            {shortTime(data.generated_at)}
          </span>
        )}
      </div>

      {error && <p className="investigator-error">{error}</p>}

      {!data ? (
        <p className="risk-empty">Loading risk scores…</p>
      ) : !data.available ? (
        <div className="risk-empty">
          <ShieldAlert size={26} color="var(--text-tertiary)" />
          <p>No risk artifacts yet.</p>
          <code>python -m risk.train</code>
        </div>
      ) : (
        <div className="risk-radar-sections">
          <section>
            <h4 className="risk-section-title"><Crosshair size={15} /> Likely targets (internal hosts)</h4>
            <p className="source-note radar-note">
              Learned risk for internal hosts that are not on the threat-intel list. External
              attackers and Bloom-flagged internal attackers are kept in the watchlist, not here.
            </p>
            <div className="risk-radar-list">
              {(data.targets || []).map((host) => (
                <div key={`${host.host}-${host.window_start}`} className="risk-radar-row">
                  <div className="risk-radar-topline">
                    <Link className="risk-host mono" to={`/investigate?ip=${encodeURIComponent(host.host)}`}>
                      {host.host}
                    </Link>
                    <span className={`risk-score ${riskTone(host.risk)}`}>{host.risk.toFixed(1)}%</span>
                  </div>
                  <div className="risk-bar-track">
                    <div className={`risk-bar-fill ${riskTone(host.risk)}`} style={{ width: `${Math.min(host.risk, 100)}%` }} />
                  </div>
                  <div className="risk-radar-meta">
                    <span className={`state-badge state-${(host.state || 'Normal').toLowerCase()}`}>
                      stage: {host.state || 'Normal'}
                    </span>
                    <span className="risk-indicators">
                      {(host.indicators || []).slice(0, 2).map((indicator) => (
                        <span key={indicator.feature} className="indicator-chip">
                          {FEATURE_LABELS[indicator.feature] || indicator.feature}
                        </span>
                      ))}
                    </span>
                    {host.known_bad ? <span className="indicator-chip indicator-bad">known bad</span> : null}
                  </div>
                </div>
              ))}
              {(data.targets || []).length === 0 && <p className="risk-empty">No internal host has a scored window yet.</p>}
            </div>
          </section>

          <section>
            <h4 className="risk-section-title"><Siren size={15} /> Active attacker watchlist</h4>
            <p className="source-note radar-note">
              External or threat-intel-flagged source IPs ranked by exponentially decayed attack count
              (half-life {data.watchlist_half_life_minutes ?? '—'} min), not by learned risk.
            </p>
            <div className="attacker-list">
              {(data.watchlist || []).map((host) => (
                <div key={host.host} className="attacker-row">
                  <div className="attacker-main">
                    <Link className="risk-host mono" to={`/investigate?ip=${encodeURIComponent(host.host)}`}>
                      {host.host}
                    </Link>
                    <span className="attacker-count">{Number(host.decayed_attacks).toFixed(1)}</span>
                  </div>
                  <div className="attacker-meta">
                    <span className="state-badge">{host.role}</span>
                    {host.known_bad && <span className="indicator-chip indicator-bad">Bloom flagged</span>}
                    <span className="attacker-types">
                      {(host.attack_types || []).slice(0, 3).join(' · ')}
                    </span>
                    <span className="attacker-time">last {shortTime(host.last_seen)}</span>
                  </div>
                </div>
              ))}
              {(data.watchlist || []).length === 0 && <p className="risk-empty">No attacker watchlist artifact yet.</p>}
            </div>
          </section>
        </div>
      )}
    </div>
  );
};

export default RiskRadar;
