import React, { useRef, useEffect, useState } from 'react';
import ForceGraph2D from 'react-force-graph-2d';
import { Network } from 'lucide-react';

const ThreatGraph = ({ data }) => {
  const containerRef = useRef(null);
  const [dimensions, setDimensions] = useState({ width: 800, height: 400 });

  useEffect(() => {
    if (containerRef.current) {
      setDimensions({
        width: containerRef.current.clientWidth,
        height: containerRef.current.clientHeight - 60 // account for header
      });
    }
  }, [containerRef]);

  if (!data || !data.nodes) return (
    <div className="glass-panel graph-container" style={{ display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
      <p style={{ color: 'var(--text-secondary)' }}>No graph data available</p>
    </div>
  );

  return (
    <div className="glass-panel graph-container" ref={containerRef} style={{ padding: '1.5rem', display: 'flex', flexDirection: 'column' }}>
      <div className="panel-header" style={{ marginBottom: '1rem' }}>
        <Network size={24} />
        Attacker-Host Comm. Network
      </div>
      <div style={{ flex: 1, position: 'relative', borderRadius: '8px', overflow: 'hidden', background: 'rgba(0,0,0,0.2)' }}>
        <ForceGraph2D
          width={dimensions.width}
          height={dimensions.height}
          graphData={{ nodes: data.nodes, links: data.edges || [] }}
          nodeLabel="id"
          nodeColor={node => {
            if (node.type === 'attacker') return '#f43f5e';
            if (node.type === 'victim') return '#38bdf8';
            return '#10b981';
          }}
          nodeRelSize={6}
          linkColor={() => 'rgba(255,255,255,0.1)'}
          linkWidth={link => Math.min(link.weight, 5)}
          linkDirectionalParticles={2}
          linkDirectionalParticleSpeed={d => d.weight * 0.001}
          backgroundColor="transparent"
        />
      </div>
    </div>
  );
};

export default ThreatGraph;
