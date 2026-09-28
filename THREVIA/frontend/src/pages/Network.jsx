import React from 'react';
import { useNavigate } from 'react-router-dom';
import { Users, ShieldAlert, Network as NetworkIcon, Boxes } from 'lucide-react';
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
          Attacker-host-port communication graph, built from every attack event plus a
          sample of surrounding traffic. Nodes are grouped into communities (connected
          clusters) to surface coordinated attack activity -- click any IP node to
          investigate it.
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
          <NetworkIcon size={20} color="var(--accent-purple)" />
          <div>
            <span className="metric-title">Port Nodes</span>
            <span className="metric-value">{graphData?.port_count ?? '-'}</span>
          </div>
        </div>
        <div className="glass-panel network-stat-card">
          <Boxes size={20} color="var(--accent-success)" />
          <div>
            <span className="metric-title">Communities Detected</span>
            <span className="metric-value">{graphData?.communities_count ?? '-'}</span>
          </div>
        </div>
      </div>

      <div className="network-page-graph">
        <ThreatGraph data={graphData} onNodeClick={handleNodeClick} />
      </div>
    </div>
  );
};

export default Network;
