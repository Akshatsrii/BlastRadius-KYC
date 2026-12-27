export default function BlastGraph({
  graph,
  simulation,
  cutEdges = [],
  onToggleEdgeCut,
  onSimulateOptimal,
  onClearSimulation,
  onRevokeEdge,
  loading,
}) {
  if (!graph) return null;

  const hops = new Map();
  hops.set(0, [{ id: graph.root, type: 'employee', sensitivity: graph.scanRisk || 0, recordsExposed: 0 }]);
  for (const node of graph.nodes || []) {
    const list = hops.get(node.hop) || [];
    list.push(node);
    hops.set(node.hop, list);
  }

  const levels = [...hops.keys()].sort((a, b) => a - b);
  const colWidth = 220;
  const rowHeight = 86;
  const maxRows = Math.max(...[...hops.values()].map((l) => l.length), 1);
  const width = Math.max(levels.length * colWidth, 560);
  const height = Math.max(maxRows * rowHeight + 40, 170);

  const positions = new Map();
  levels.forEach((lvl, colIdx) => {
    const items = hops.get(lvl);
    const stepY = height / (items.length + 1);
    items.forEach((item, rowIdx) => {
      positions.set(item.id, {
        x: 95 + colIdx * colWidth,
        y: stepY * (rowIdx + 1),
        item,
      });
    });
  });

  const cutSet = new Set(cutEdges.map((e) => `${e.from}->${e.to}`));
  const severedSet = new Set(simulation?.reduction?.severedNodeIds || []);

  return (
    <div className="blast-card">
      <div className="blast-summary">
        <div>
          <h3>Blast Radius: <code>{graph.root}</code></h3>
          <p className="subtitle">
            BFS reachability ({graph.usingDefaultTopology ? 'default banking topology' : 'custom access graph'}) • Click any edge to run What-If cut simulation
          </p>
        </div>
        <div className="blast-kpis">
          <span className="pill">Max Hop: <b>{graph.maxHop}</b></span>
          <span className="pill">Reachable Assets: <b>{graph.reachableCount}</b></span>
          <span className="pill danger">Exposed Records: <b>{graph.totalRecordsExposed.toLocaleString()}</b></span>
          <span className="pill warn">Blast Score: <b>{graph.blastScore}</b></span>
        </div>
      </div>

      <div className="toolbar">
        <button
          type="button"
          disabled={loading || !(graph.edges || []).length}
          onClick={onSimulateOptimal}
        >
          Simulate Optimal Cut
        </button>
        {cutEdges.length > 0 && (
          <button type="button" className="secondary" disabled={loading} onClick={onClearSimulation}>
            Clear Simulation ({cutEdges.length})
          </button>
        )}
      </div>

      {simulation && (
        <div className="sim-banner" role="status">
          <div>
            <b>What-If Simulation Impact:</b>{' '}
            Exposed records drop from <b>{simulation.before.totalRecordsExposed.toLocaleString()}</b> to{' '}
            <b>{simulation.after.totalRecordsExposed.toLocaleString()}</b>{' '}
            (<span className="kpi-value ok" style={{ fontSize: '0.95rem' }}>
              -{simulation.reduction.recordsSaved.toLocaleString()} records / -{simulation.reduction.recordsSavedPct}%
            </span>) • Blast Score -{simulation.reduction.blastScoreSavedPct}%
          </div>
          {simulation.reduction.severedNodeIds.length > 0 && (
            <div className="muted" style={{ marginTop: 4, marginBottom: 0 }}>
              Isolated assets: {simulation.reduction.severedNodeIds.join(', ')}
            </div>
          )}
        </div>
      )}

      <div className="graph-legend" aria-label="Graph node legend">
        <span><i className="dot dot-cyan" /> Employee / Mailbox</span>
        <span><i className="dot dot-amber" /> Shared Drive</span>
        <span><i className="dot dot-red" /> KYC Vault</span>
        <span><i className="dot dot-cut" /> Simulated Cut Edge</span>
      </div>

      <div className="svg-wrap">
        <svg viewBox={`0 0 ${width} ${height}`} className="graph-svg" role="img" aria-label="Blast radius graph">
          <defs>
            <marker id="edge-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#64748b" />
            </marker>
            <marker id="edge-arrow-cut" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#dc2626" />
            </marker>
          </defs>
          {(graph.edges || []).map((edge, idx) => {
            const fromPos = positions.get(edge.from);
            const toPos = positions.get(edge.to);
            if (!fromPos || !toPos) return null;
            const isCut = cutSet.has(`${edge.from}->${edge.to}`);
            return (
              <g
                key={`${edge.from}-${edge.to}-${idx}`}
                className="graph-edge-group"
                onClick={() => onToggleEdgeCut?.(edge)}
                style={{ cursor: onToggleEdgeCut ? 'pointer' : 'default' }}
              >
                <line
                  x1={fromPos.x + 76}
                  y1={fromPos.y}
                  x2={toPos.x - 80}
                  y2={toPos.y}
                  className={`graph-edge ${isCut ? 'cut' : ''}`}
                  markerEnd={isCut ? 'url(#edge-arrow-cut)' : 'url(#edge-arrow)'}
                />
                <text
                  x={(fromPos.x + toPos.x) / 2}
                  y={(fromPos.y + toPos.y) / 2 - 6}
                  className="edge-label"
                  textAnchor="middle"
                >
                  {isCut ? `${edge.relation} [CUT]` : edge.relation}
                </text>
              </g>
            );
          })}

          {[...positions.entries()].map(([id, { x, y, item }]) => {
            const isSevered = severedSet.has(id);
            return (
              <g
                key={id}
                transform={`translate(${x}, ${y})`}
                className={isSevered ? 'graph-node-group severed' : 'graph-node-group'}
              >
                <rect x="-78" y="-24" width="156" height="48" rx="8" className={`graph-node ${item.type}`} />
                <text y="-3" textAnchor="middle" className="node-title">
                  {id.length > 20 ? `${id.slice(0, 18)}..` : id}
                </text>
                <text y="14" textAnchor="middle" className="node-meta">
                  {item.type} {item.recordsExposed ? `• ${item.recordsExposed} rec` : ''}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      {(graph.edges || []).length > 0 && (
        <ul className="paths-list">
          {graph.edges.map((edge, idx) => {
            const isCut = cutSet.has(`${edge.from}->${edge.to}`);
            return (
              <li key={`${edge.from}->${edge.to}-${idx}`}>
                <span>
                  <code>{edge.from}</code> → <code>{edge.to}</code> ({edge.relation} • {edge.recordsExposed.toLocaleString()} records)
                </span>
                <div className="actions">
                  {onToggleEdgeCut && (
                    <button
                      type="button"
                      className={isCut ? '' : 'secondary'}
                      disabled={loading}
                      onClick={() => onToggleEdgeCut(edge)}
                    >
                      {isCut ? 'Restore Edge' : 'Simulate Cut'}
                    </button>
                  )}
                  {!graph.usingDefaultTopology && onRevokeEdge && (
                    <button
                      type="button"
                      className="secondary"
                      disabled={loading}
                      onClick={() => onRevokeEdge(edge)}
                    >
                      Revoke Edge
                    </button>
                  )}
                </div>
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}
