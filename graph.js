/**
 * Blast Radius Exposure Graph Engine
 * Uses Adjacency List + Breadth-First Search (BFS) in O(V + E) to compute
 * shortest compromise paths and reachable customer KYC records from an employee node.
 */

function defaultEdgesFor(employeeId) {
  return [
    {
      from: employeeId,
      to: `mailbox:${employeeId}`,
      toType: 'mailbox',
      relation: 'owns_mailbox',
      sensitivity: 7,
      recordsExposed: 180,
    },
    {
      from: `mailbox:${employeeId}`,
      to: 'drive:branch-kyc-uploads',
      toType: 'shared_drive',
      relation: 'reads_drive',
      sensitivity: 8,
      recordsExposed: 950,
    },
    {
      from: 'drive:branch-kyc-uploads',
      to: 'vault:retail-aadhaar-pan',
      toType: 'kyc_vault',
      relation: 'accesses_vault',
      sensitivity: 10,
      recordsExposed: 4200,
    },
  ];
}

function buildAdjacencyList(edges) {
  const adj = new Map();
  for (const edge of edges) {
    if (!adj.has(edge.from)) adj.set(edge.from, []);
    adj.get(edge.from).push(edge);
  }
  return adj;
}

/**
 * Compute BFS reachability & blast radius metrics starting from rootId.
 */
function analyzeBlastRadius(rootId, edges, maxDepth = 4) {
  const activeEdges = edges && edges.length > 0 ? edges : defaultEdgesFor(rootId);
  const adj = buildAdjacencyList(activeEdges);

  const visited = new Set([rootId]);
  const queue = [{ node: rootId, depth: 0, path: [rootId] }];
  const reachableNodes = [];
  const traversedEdges = [];
  let totalRecordsExposed = 0;
  let maxHop = 0;
  let blastScore = 0;

  while (queue.length > 0) {
    const { node, depth, path } = queue.shift();
    if (depth >= maxDepth) continue;

    const neighbors = adj.get(node) || [];
    for (const edge of neighbors) {
      traversedEdges.push({
        from: edge.from,
        to: edge.to,
        relation: edge.relation,
        sensitivity: edge.sensitivity,
        recordsExposed: edge.recordsExposed,
      });

      if (!visited.has(edge.to)) {
        visited.add(edge.to);
        const hop = depth + 1;
        const nextPath = [...path, edge.to];
        maxHop = Math.max(maxHop, hop);
        totalRecordsExposed += edge.recordsExposed || 0;
        // Closer hops amplify blast score faster (hop decay)
        blastScore += Math.round(((edge.sensitivity || 5) * 10) / hop);

        reachableNodes.push({
          id: edge.to,
          type: edge.toType || 'shared_drive',
          hop,
          relation: edge.relation,
          sensitivity: edge.sensitivity || 5,
          recordsExposed: edge.recordsExposed || 0,
          shortestPath: nextPath,
        });

        queue.push({ node: edge.to, depth: hop, path: nextPath });
      }
    }
  }

  return {
    root: rootId,
    usingDefaultTopology: !edges || edges.length === 0,
    maxHop,
    reachableCount: reachableNodes.length,
    totalRecordsExposed,
    blastScore,
    nodes: reachableNodes,
    edges: traversedEdges,
  };
}

function edgeKey(edge) {
  return `${String(edge.from || '').trim()}->${String(edge.to || '').trim()}`;
}

/**
 * Rank single-edge cuts by customer records saved and blast score reduction.
 */
function rankOptimalCuts(rootId, edges, maxDepth = 4, topK = 3) {
  const baseline = analyzeBlastRadius(rootId, edges, maxDepth);
  const activeEdges = edges && edges.length > 0 ? edges : defaultEdgesFor(rootId);
  const candidates = [];

  for (const edge of baseline.edges) {
    const cutKey = edgeKey(edge);
    const remaining = activeEdges.filter((e) => edgeKey(e) !== cutKey);
    const after = analyzeBlastRadius(rootId, remaining, maxDepth);
    const recordsSaved = Math.max(0, baseline.totalRecordsExposed - after.totalRecordsExposed);
    const blastScoreSaved = Math.max(0, baseline.blastScore - after.blastScore);
    const recordsSavedPct =
      baseline.totalRecordsExposed > 0
        ? Number(((recordsSaved / baseline.totalRecordsExposed) * 100).toFixed(1))
        : 0;

    candidates.push({
      from: edge.from,
      to: edge.to,
      relation: edge.relation,
      recordsSaved,
      recordsSavedPct,
      blastScoreSaved,
      remainingRecords: after.totalRecordsExposed,
    });
  }

  return candidates
    .sort((a, b) => b.recordsSaved - a.recordsSaved || b.blastScoreSaved - a.blastScoreSaved)
    .slice(0, topK);
}

/**
 * What-If simulator: compute exact before/after Blast Radius metrics when removing cutEdges.
 */
function simulateEdgeCuts(rootId, edges, cutEdges = [], maxDepth = 4) {
  const activeEdges = edges && edges.length > 0 ? edges : defaultEdgesFor(rootId);
  const before = analyzeBlastRadius(rootId, activeEdges, maxDepth);
  const cutSet = new Set((Array.isArray(cutEdges) ? cutEdges : []).map(edgeKey));

  // If all edges are cut, pass a sentinel non-matching edge so defaultEdgesFor fallback does not re-populate
  const remaining = activeEdges.filter((e) => !cutSet.has(edgeKey(e)));
  const effectiveRemaining =
    remaining.length > 0
      ? remaining
      : [{ from: '__isolated__', to: '__none__', toType: 'shared_drive', relation: 'none', sensitivity: 0, recordsExposed: 0 }];

  const after = analyzeBlastRadius(rootId, effectiveRemaining, maxDepth);
  const afterNodeIds = new Set(after.nodes.map((n) => n.id));
  const severedNodeIds = before.nodes.filter((n) => !afterNodeIds.has(n.id)).map((n) => n.id);

  const recordsSaved = Math.max(0, before.totalRecordsExposed - after.totalRecordsExposed);
  const blastScoreSaved = Math.max(0, before.blastScore - after.blastScore);
  const recordsSavedPct =
    before.totalRecordsExposed > 0
      ? Number(((recordsSaved / before.totalRecordsExposed) * 100).toFixed(1))
      : 0;
  const blastScoreSavedPct =
    before.blastScore > 0 ? Number(((blastScoreSaved / before.blastScore) * 100).toFixed(1)) : 0;

  return {
    root: rootId,
    usingDefaultTopology: before.usingDefaultTopology,
    cutEdges: (Array.isArray(cutEdges) ? cutEdges : []).map((e) => ({ from: e.from, to: e.to })),
    before: {
      reachableCount: before.reachableCount,
      totalRecordsExposed: before.totalRecordsExposed,
      blastScore: before.blastScore,
      maxHop: before.maxHop,
    },
    after: {
      reachableCount: after.reachableCount,
      totalRecordsExposed: after.totalRecordsExposed,
      blastScore: after.blastScore,
      maxHop: after.maxHop,
      nodes: after.nodes,
      edges: remaining.length > 0 ? after.edges : [],
    },
    reduction: {
      recordsSaved,
      recordsSavedPct,
      blastScoreSaved,
      blastScoreSavedPct,
      severedNodeIds,
    },
    rankedRecommendations: rankOptimalCuts(rootId, activeEdges, maxDepth, 3),
  };
}

module.exports = {
  analyzeBlastRadius,
  defaultEdgesFor,
  buildAdjacencyList,
  simulateEdgeCuts,
  rankOptimalCuts,
};
