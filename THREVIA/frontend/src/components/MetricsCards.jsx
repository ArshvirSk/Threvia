import React from 'react';
import { Activity, ShieldAlert, Crosshair, AlertTriangle } from 'lucide-react';

const MetricsCards = ({ metrics }) => {
  if (!metrics) return null;

  return (
    <div className="metrics-grid">
      <div className="glass-panel metric-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <span className="metric-title">Total Events</span>
          <Activity size={20} color="var(--accent-primary)" />
        </div>
        <span className="metric-value">{metrics.total_events.toLocaleString()}</span>
      </div>

      <div className="glass-panel metric-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <span className="metric-title">Detected Attacks</span>
          <Crosshair size={20} color="var(--accent-danger)" />
        </div>
        <span className="metric-value">{metrics.detected_attacks.toLocaleString()}</span>
      </div>

      <div className="glass-panel metric-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <span className="metric-title">Known-Bad Flow Hits (Bloom)</span>
          <ShieldAlert size={20} color="var(--accent-warning)" />
        </div>
        <span className="metric-value">{metrics.known_bad_hits.toLocaleString()}</span>
      </div>

      <div className="glass-panel metric-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <span className="metric-title">Attack Spikes (DGIM)</span>
          <AlertTriangle size={20} color="var(--accent-danger)" />
        </div>
        <span className="metric-value">{metrics.attack_spikes.toLocaleString()}</span>
      </div>
    </div>
  );
};

export default MetricsCards;
