import React, { useRef, useEffect, useState } from 'react';
import ForceGraph2D from 'react-force-graph-2d';
import { Network } from 'lucide-react';

const ROLE_COLORS = {
  attacker: '#e11d48',
  host: '#0284c7'
};

const ThreatGraph = ({ data, onNodeClick }) => {
  const containerRef = useRef(null);
  const [dimensions, setDimensions] = useState({ width: 800, height: 500 });

  const [stableGraphData, setStableGraphData] = useState({ nodes: [], links: [] });

  useEffect(() => {
    const handleResize = () => {
      if (containerRef.current) {
        setDimensions({
          width: containerRef.current.clientWidth,
          height: containerRef.current.clientHeight - 60
        });
      }
    };
    handleResize();
    window.addEventListener('resize', handleResize);
    return () => window.removeEventListener('resize', handleResize);
  }, []);

  useEffect(() => {
    if (!data || !data.nodes) return;
    const nextData = { nodes: data.nodes, links: data.edges || [] };
    
    // Prevent React-Force-Graph from resetting physics ("blasting") every 
    // 5s polling interval by keeping the object reference stable if identical.
    setStableGraphData((prev) => {
      if (JSON.stringify(prev) === JSON.stringify(nextData)) {
        return prev;
      }
      return nextData;
    });
  }, [data]);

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
        <span className="legend-hint">Arrows show communication direction (src → dst). Click a node to investigate it.</span>
      </div>

      <div className="graph-canvas-wrap">
        <ForceGraph2D
          width={dimensions.width}
          height={dimensions.height}
          graphData={stableGraphData}
          nodeLabel={(node) => `${node.id} (${node.role}, ${node.connections} connections)`}
          nodeRelSize={5}
          nodeVal={(node) => (node.role === 'attacker' ? 12 : 5)}
          nodeCanvasObject={(node, ctx, globalScale) => {
            const isAttacker = node.role === 'attacker';
            const radius = isAttacker ? 7 : 4;
            ctx.beginPath();
            ctx.arc(node.x, node.y, radius, 0, 2 * Math.PI);
            ctx.fillStyle = ROLE_COLORS[node.role] || ROLE_COLORS.host;
            ctx.fill();

            // Label attacker nodes directly on canvas (there are only a
            // handful); host nodes stay unlabeled to avoid clutter and
            // show their IP on hover via nodeLabel instead.
            if (isAttacker) {
              const fontSize = 11 / globalScale;
              ctx.font = `600 ${fontSize}px Inter, sans-serif`;
              ctx.fillStyle = '#0f172a';
              ctx.textAlign = 'center';
              ctx.fillText(node.id, node.x, node.y - radius - 4);
            }
          }}
          linkColor={(link) => (link.value > 50 ? 'rgba(225, 29, 72, 0.35)' : 'rgba(15, 23, 42, 0.12)')}
          linkWidth={(link) => Math.min(Math.log2(link.value + 1), 4)}
          linkDirectionalArrowLength={4}
          linkDirectionalArrowRelPos={1}
          linkDirectionalParticles={(link) => (link.value > 50 ? 2 : 0)}
          linkDirectionalParticleColor={() => ROLE_COLORS.attacker}
          backgroundColor="transparent"
          onNodeClick={(node) => {
            if (onNodeClick) onNodeClick(node.id);
          }}
        />
      </div>
    </div>
  );
};

export default ThreatGraph;
