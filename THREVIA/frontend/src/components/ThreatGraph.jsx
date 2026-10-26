import React, { useRef, useEffect, useState, useMemo } from 'react';
import ForceGraph2D from 'react-force-graph-2d';
import { Network, ZoomIn, ZoomOut, Maximize2 } from 'lucide-react';

const CATEGORY_COLORS = {
  attacker: '#e11d48',       // Crimson
  dns: '#f59e0b',            // Amber
  gateway: '#8b5cf6',        // Violet
  web: '#10b981',            // Emerald
  compromised: '#f97316',    // Orange
  internal: '#0284c7',       // Azure
  external: '#64748b'        // Slate
};

function getNodeColor(node) {
  if (node.role === 'attacker') return CATEGORY_COLORS.attacker;
  if (node.id === '192.168.10.3') return CATEGORY_COLORS.dns;
  if (node.id === '192.168.10.1') return CATEGORY_COLORS.gateway;
  if (node.id === '192.168.10.50') return CATEGORY_COLORS.web;
  if (node.category && node.category.includes('Infected')) return CATEGORY_COLORS.compromised;
  if (node.id.startsWith('192.168.10.')) return CATEGORY_COLORS.internal;
  return CATEGORY_COLORS.external;
}

const ThreatGraph = ({ data, onNodeClick }) => {
  const containerRef = useRef(null);
  const fgRef = useRef();
  const hasAutoFittedRef = useRef(false);
  const [dimensions, setDimensions] = useState({ width: 800, height: 520 });
  const [filterMode, setFilterMode] = useState('all'); // 'all', 'attacks', 'internal'

  const [stableGraphData, setStableGraphData] = useState({ nodes: [], links: [] });

  useEffect(() => {
    const handleResize = () => {
      if (containerRef.current) {
        setDimensions({
          width: containerRef.current.clientWidth,
          height: Math.max(containerRef.current.clientHeight - 80, 520)
        });
      }
    };
    handleResize();
    window.addEventListener('resize', handleResize);
    return () => window.removeEventListener('resize', handleResize);
  }, []);

  useEffect(() => {
    if (!data || !data.nodes || data.nodes.length === 0) return;

    setStableGraphData((prev) => {
      // If topology node count and IDs are identical, keep exact same reference
      if (prev.nodes && prev.nodes.length === data.nodes.length) {
        const prevIds = new Set(prev.nodes.map((n) => n.id));
        const isIdentical = data.nodes.every((n) => prevIds.has(n.id));
        if (isIdentical) {
          return prev;
        }
      }

      // Preserve existing physics coordinates to prevent layout explosion
      const existingMap = new Map((prev.nodes || []).map((n) => [n.id, n]));
      const nextNodes = data.nodes.map((n) => {
        const existing = existingMap.get(n.id);
        if (existing && existing.x !== undefined) {
          return { ...n, x: existing.x, y: existing.y, vx: existing.vx, vy: existing.vy };
        }
        return { ...n };
      });

      const nextLinks = (data.edges || []).map((e) => ({
        source: e.source,
        target: e.target,
        value: e.value,
        bytes: e.bytes,
        has_attack: e.has_attack
      }));

      return { nodes: nextNodes, links: nextLinks };
    });
  }, [data]);

  // Filtered graph view based on selected chip
  const displayGraphData = useMemo(() => {
    hasAutoFittedRef.current = false;
    if (fgRef.current) {
      fgRef.current.d3ReheatSimulation();
    }
    if (!stableGraphData.nodes.length) return { nodes: [], links: [] };
    if (filterMode === 'all') return stableGraphData;

    let allowedNodeIds;
    if (filterMode === 'attacks') {
      const attackNodes = new Set();
      stableGraphData.nodes.forEach((n) => {
        if (n.role === 'attacker' || (n.category && n.category.includes('Infected'))) {
          attackNodes.add(n.id);
        }
      });
      stableGraphData.links.forEach((l) => {
        const src = typeof l.source === 'object' ? l.source.id : l.source;
        const tgt = typeof l.target === 'object' ? l.target.id : l.target;
        if (l.has_attack) {
          attackNodes.add(src);
          attackNodes.add(tgt);
        }
      });
      allowedNodeIds = attackNodes;
    } else if (filterMode === 'internal') {
      allowedNodeIds = new Set(
        stableGraphData.nodes
          .filter((n) => n.id.startsWith('192.168.10.'))
          .map((n) => n.id)
      );
    }

    const filteredNodes = stableGraphData.nodes.filter((n) => allowedNodeIds.has(n.id));
    const filteredLinks = stableGraphData.links.filter((l) => {
      const src = typeof l.source === 'object' ? l.source.id : l.source;
      const tgt = typeof l.target === 'object' ? l.target.id : l.target;
      return allowedNodeIds.has(src) && allowedNodeIds.has(tgt);
    });

    return { nodes: filteredNodes, links: filteredLinks };
  }, [stableGraphData, filterMode]);

  const handleZoomIn = () => {
    if (fgRef.current) fgRef.current.zoom(fgRef.current.zoom() * 1.3, 300);
  };

  const handleZoomOut = () => {
    if (fgRef.current) fgRef.current.zoom(fgRef.current.zoom() / 1.3, 300);
  };

  const handleFitView = () => {
    if (fgRef.current) fgRef.current.zoomToFit(400, 35);
  };

  if (!data || !data.nodes) {
    return (
      <div className="glass-panel graph-container" style={{ display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
        <p style={{ color: 'var(--text-secondary)' }}>Loading network graph topology…</p>
      </div>
    );
  }

  return (
    <div className="glass-panel graph-container" ref={containerRef} style={{ padding: '1.25rem', display: 'flex', flexDirection: 'column' }}>
      <div className="panel-header" style={{ marginBottom: '0.75rem', display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
          <Network size={22} />
          <span>Enterprise Topology & Threat Network</span>
          <span className="panel-hint" style={{ marginLeft: '0.5rem' }}>
            {displayGraphData.nodes.length} nodes · {displayGraphData.links.length} active links
          </span>
        </div>

        {/* View Controls & Filter Buttons */}
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
          <div className="filter-chips-row" style={{ display: 'flex', gap: '0.25rem' }}>
            <button
              type="button"
              className={`preset-chip ${filterMode === 'all' ? 'active' : ''}`}
              onClick={() => setFilterMode('all')}
              style={{ padding: '0.25rem 0.6rem', fontSize: '0.75rem' }}
            >
              All Hosts ({stableGraphData.nodes.length})
            </button>
            <button
              type="button"
              className={`preset-chip ${filterMode === 'attacks' ? 'active' : ''}`}
              onClick={() => setFilterMode('attacks')}
              style={{ padding: '0.25rem 0.6rem', fontSize: '0.75rem' }}
            >
              Threats & Victims
            </button>
            <button
              type="button"
              className={`preset-chip ${filterMode === 'internal' ? 'active' : ''}`}
              onClick={() => setFilterMode('internal')}
              style={{ padding: '0.25rem 0.6rem', fontSize: '0.75rem' }}
            >
              Internal Subnet
            </button>
          </div>

          <div style={{ display: 'flex', gap: '0.25rem', marginLeft: '0.5rem' }}>
            <button type="button" className="preset-chip" onClick={handleZoomIn} title="Zoom In" style={{ padding: '0.25rem 0.45rem' }}>
              <ZoomIn size={14} />
            </button>
            <button type="button" className="preset-chip" onClick={handleZoomOut} title="Zoom Out" style={{ padding: '0.25rem 0.45rem' }}>
              <ZoomOut size={14} />
            </button>
            <button type="button" className="preset-chip" onClick={handleFitView} title="Fit View" style={{ padding: '0.25rem 0.45rem' }}>
              <Maximize2 size={14} />
            </button>
          </div>
        </div>
      </div>

      <div className="graph-legend" style={{ display: 'flex', flexWrap: 'wrap', gap: '0.85rem', marginBottom: '0.5rem', fontSize: '0.78rem' }}>
        <span><i style={{ background: CATEGORY_COLORS.attacker }} /> Attacker IP</span>
        <span><i style={{ background: CATEGORY_COLORS.dns }} /> DNS Server</span>
        <span><i style={{ background: CATEGORY_COLORS.gateway }} /> Gateway</span>
        <span><i style={{ background: CATEGORY_COLORS.web }} /> Web Server</span>
        <span><i style={{ background: CATEGORY_COLORS.compromised }} /> Compromised Host</span>
        <span><i style={{ background: CATEGORY_COLORS.internal }} /> Internal Host</span>
        <span><i style={{ background: CATEGORY_COLORS.external }} /> External Cloud</span>
        <span className="legend-hint" style={{ marginLeft: 'auto' }}>
          Red directional particles indicate malicious traffic. Click any node to investigate.
        </span>
      </div>

      <div className="graph-canvas-wrap" style={{ position: 'relative', flex: 1, minHeight: '520px', borderRadius: '8px', overflow: 'hidden' }}>
        <ForceGraph2D
          ref={fgRef}
          width={dimensions.width}
          height={dimensions.height}
          graphData={displayGraphData}
          cooldownTicks={120}
          d3VelocityDecay={0.4}
          warmupTicks={25}
          onEngineStop={() => {
            if (fgRef.current && !hasAutoFittedRef.current) {
              fgRef.current.zoomToFit(400, 35);
              hasAutoFittedRef.current = true;
            }
          }}
          nodeLabel={(node) => {
            const cat = node.category || (node.role === 'attacker' ? 'Attacker' : 'Host');
            return `<div style="background:#0f172a;color:#f8fafc;padding:6px 10px;border-radius:6px;font-family:Inter,sans-serif;font-size:12px;box-shadow:0 4px 12px rgba(0,0,0,0.3);">
              <strong>${node.id}</strong><br/>
              <span style="color:#94a3b8">${cat}</span><br/>
              <span>${node.connections} connections · Community #${node.group}</span>
            </div>`;
          }}
          nodeRelSize={5}
          nodeCanvasObject={(node, ctx, globalScale) => {
            const isAttacker = node.role === 'attacker';
            const isKeyServer = node.id === '192.168.10.3' || node.id === '192.168.10.1' || node.id === '192.168.10.50';
            const isCompromised = node.category && node.category.includes('Infected');

            let radius = 4.5;
            if (isAttacker) radius = 7.5;
            else if (isKeyServer) radius = 7;
            else if (isCompromised) radius = 5.5;

            // Draw outer glow / ring for attackers & key servers
            if (isAttacker || isKeyServer) {
              ctx.beginPath();
              ctx.arc(node.x, node.y, radius + 2.5, 0, 2 * Math.PI);
              ctx.fillStyle = isAttacker ? 'rgba(225, 29, 72, 0.2)' : 'rgba(245, 158, 11, 0.2)';
              ctx.fill();
            }

            // Draw node circle
            ctx.beginPath();
            ctx.arc(node.x, node.y, radius, 0, 2 * Math.PI);
            ctx.fillStyle = getNodeColor(node);
            ctx.fill();

            // Label attacker and key infrastructure nodes directly on canvas
            if (isAttacker || isKeyServer || (globalScale > 1.8 && node.connections > 10)) {
              const fontSize = 10 / globalScale;
              ctx.font = `600 ${fontSize}px Inter, sans-serif`;
              ctx.fillStyle = '#0f172a';
              ctx.textAlign = 'center';
              let labelText = node.id;
              if (node.id === '192.168.10.3') labelText = 'DNS (192.168.10.3)';
              else if (node.id === '192.168.10.1') labelText = 'Gateway (192.168.10.1)';
              else if (node.id === '192.168.10.50') labelText = 'Web (192.168.10.50)';
              ctx.fillText(labelText, node.x, node.y - radius - 3);
            }
          }}
          linkColor={(link) => (link.has_attack ? 'rgba(225, 29, 72, 0.6)' : 'rgba(100, 116, 139, 0.22)')}
          linkWidth={(link) => (link.has_attack ? Math.min(Math.log2((link.value || 1) + 1), 3.5) : 1)}
          linkDirectionalArrowLength={(link) => (link.has_attack ? 5 : 3)}
          linkDirectionalArrowRelPos={1}
          linkDirectionalParticles={(link) => (link.has_attack ? 2 : 0)}
          linkDirectionalParticleSpeed={0.006}
          linkDirectionalParticleColor={() => CATEGORY_COLORS.attacker}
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
