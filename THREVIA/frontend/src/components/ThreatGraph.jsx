import React, { useRef, useEffect, useState } from 'react';
import ForceGraph2D from 'react-force-graph-2d';
import { Network } from 'lucide-react';

const ROLE_COLORS = {
  attacker: '#e11d48',
  host: '#0284c7',
  port: '#9333ea'
};

const ThreatGraph = ({ data, onNodeClick }) => {
  const containerRef = useRef(null);
  const [dimensions, setDimensions] = useState({ width: 800, height: 500 });

  useEffect(() => {
    if (containerRef.current) {
      setDimensions({
        width: containerRef.current.clientWidth,
        height: containerRef.current.clientHeight - 60
      });
    }
  }, [containerRef, data]);

  if (!data || !data.nodes) {
    return (
      <div className="glass-panel graph-container" style={{ display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
        <p style={{ color: 'var(--text-secondary)' }}>No graph data available</p>
      </div>
    );
  }

  return (
    <div className="glass-panel graph-container" ref={containerRef} style={{ padding: '1.5rem', display: 'flex', flexDirection: 'column' }}>
      <div className="panel-header" style={{ marginBottom: '0.75rem' }}>
        <Network size={24} />
        Attacker-Host Comm. Network
      </div>

      <div className="graph-legend">
        <span><i style={{ background: ROLE_COLORS.attacker }} /> Attacker IP</span>
        <span><i style={{ background: ROLE_COLORS.host }} /> Host / Victim IP</span>
        <span><i style={{ background: ROLE_COLORS.port }} /> Destination Port</span>
      </div>

      <div className="graph-canvas-wrap">
        <ForceGraph2D
          width={dimensions.width}
          height={dimensions.height}
          graphData={{ nodes: data.nodes, links: data.edges || [] }}
          nodeLabel={(node) => `${node.id} (${node.role})`}
          nodeColor={(node) => ROLE_COLORS[node.role] || ROLE_COLORS.host}
          nodeRelSize={5}
          nodeVal={(node) => (node.role === 'attacker' ? 10 : node.role === 'port' ? 3 : 5)}
          linkColor={() => 'rgba(15, 23, 42, 0.12)'}
          linkWidth={(link) => Math.min(link.value || 1, 5)}
          linkDirectionalParticles={(link) => (link.value > 100 ? 2 : 0)}
          linkDirectionalParticleColor={() => ROLE_COLORS.attacker}
          backgroundColor="transparent"
          onNodeClick={(node) => {
            if (onNodeClick && node.type === 'ip') onNodeClick(node.id);
          }}
        />
      </div>
    </div>
  );
};

export default ThreatGraph;
