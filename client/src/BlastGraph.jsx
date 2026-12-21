export default function BlastGraph({ graph }) {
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

  return (
    <div className="blast-card">
      <div className="blast-summary">
        <div>
          <h3>Blast Radius: <code>{graph.root}</code></h3>
          <p className="subtitle">
            BFS reachability ({graph.usingDefaultTopology ? 'default banking topology' : 'custom access graph'})
          </p>
        </div>
        <div className="blast-kpis">
          <span className="pill">Max Hop: <b>{graph.maxHop}</b></span>
          <span className="pill">Reachable Assets: <b>{graph.reachableCount}</b></span>
          <span className="pill danger">Exposed Records: <b>{graph.totalRecordsExposed.toLocaleString()}</b></span>
          <span className="pill warn">Blast Score: <b>{graph.blastScore}</b></span>
        </div>
      </div>

      <div className="graph-legend" aria-label="Graph node legend">
        <span><i className="dot dot-cyan" /> Employee / Mailbox</span>
        <span><i className="dot dot-amber" /> Shared Drive</span>
        <span><i className="dot dot-red" /> KYC Vault</span>
      </div>

      <div className="svg-wrap">
        <svg viewBox={`0 0 ${width} ${height}`} className="graph-svg" role="img" aria-label="Blast radius graph">
          {(graph.edges || []).map((edge, idx) => {
            const fromPos = positions.get(edge.from);
            const toPos = positions.get(edge.to);
            if (!fromPos || !toPos) return null;
            return (
              <g key={`${edge.from}-${edge.to}-${idx}`}>
                <line
                  x1={fromPos.x}
                  y1={fromPos.y}
                  x2={toPos.x}
                  y2={toPos.y}
                  className="graph-edge"
                />
                <text
                  x={(fromPos.x + toPos.x) / 2}
                  y={(fromPos.y + toPos.y) / 2 - 6}
                  className="edge-label"
                  textAnchor="middle"
                >
                  {edge.relation}
                </text>
              </g>
            );
          })}

          {[...positions.entries()].map(([id, { x, y, item }]) => (
            <g key={id} transform={`translate(${x}, ${y})`}>
              <rect x="-78" y="-24" width="156" height="48" rx="8" className={`graph-node ${item.type}`} />
              <text y="-3" textAnchor="middle" className="node-title">
                {id.length > 20 ? `${id.slice(0, 18)}..` : id}
              </text>
              <text y="14" textAnchor="middle" className="node-meta">
                {item.type} {item.recordsExposed ? `• ${item.recordsExposed} rec` : ''}
              </text>
            </g>
          ))}
        </svg>
      </div>

      {(graph.nodes || []).length > 0 && (
        <ul className="paths-list">
          {graph.nodes.map((n) => (
            <li key={n.id}>
              <span>
                <b>Hop {n.hop}</b>: {n.shortestPath.join(' → ')}
              </span>
              <span className="muted">
                sensitivity {n.sensitivity}/10 • {n.recordsExposed.toLocaleString()} records
              </span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
