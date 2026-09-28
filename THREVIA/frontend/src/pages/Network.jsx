import React from 'react';
import { useNavigate } from 'react-router-dom';
import { Users, ShieldAlert, Boxes, Radio, Activity } from 'lucide-react';
import useThreviaData from '../hooks/useThreviaData';
import ThreatGraph from '../components/ThreatGraph';

const Network = () => {
  const { graphData } = useThreviaData();
  const navigate = useNavigate();

  const handleNodeClick = (ip) => {
    navigate(`/investigate?ip=${encodeURIComponent(ip)}`);
  };

  return (
    <div className="page">
      <header className="page-header">
        <h2>Network</h2>
        <p>
          Directed attacker-host communication graph, built from every attack event plus a
          sample of surrounding traffic. Nodes are grouped into communities (connected
          it. Visualized using a <strong>Force-Directed Layout (d3-force)</strong>, this 
          is a small lab testbed (CICIDS2017), so expect a handful of hosts, not
          thousands -- the interesting signal is which few IPs are attackers, not scale.
        </p>
      </header>

      <div className="network-stats-row">
        <div className="glass-panel network-stat-card">
          <ShieldAlert size={20} color="var(--accent-danger)" />
          <div>
            <span className="metric-title">Attacker Nodes</span>
            <span className="metric-value">{graphData?.attacker_count ?? '-'}</span>
          </div>
        </div>
        <div className="glass-panel network-stat-card">
          <Users size={20} color="var(--accent-primary)" />
          <div>
            <span className="metric-title">Host Nodes</span>
            <span className="metric-value">{graphData?.host_count ?? '-'}</span>
          </div>
        </div>
        <div className="glass-panel network-stat-card">
          <Boxes size={20} color="var(--accent-success)" />
          <div>
            <span className="metric-title">Communities Detected</span>
            <span className="metric-value">{graphData?.communities_count ?? '-'}</span>
          </div>
        </div>
        <div className="glass-panel network-stat-card">
          <Activity size={20} color="var(--accent-warning)" />
          <div>
            <span className="metric-title">Highest Degree Node</span>
            <span className="metric-value">{graphData?.highest_node ?? '-'}</span>
          </div>
        </div>
      </div>

      <div className="dashboard-grid">
        <div className="network-page-graph-wrap">
          <ThreatGraph data={graphData} onNodeClick={handleNodeClick} />
        </div>

        <div className="glass-panel top-ports-panel">
          <div className="panel-header">
            <Radio size={22} />
            Top Targeted Ports
          </div>
          {(!graphData?.top_ports || graphData.top_ports.length === 0) ? (
            <p style={{ color: 'var(--text-secondary)' }}>No port data available</p>
          ) : (
            <div className="top-ports-list">
              {graphData.top_ports.map((p) => (
                <div key={p.port} className="top-port-row">
                  <span className="top-port-number">:{p.port}</span>
                  <div className="top-port-bar-track">
                    <div
                      className="top-port-bar-fill"
                      style={{ width: `${(p.count / graphData.top_ports[0].count) * 100}%` }}
                    />
                  </div>
                  <span className="top-port-count">{p.count}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

export default Network;
