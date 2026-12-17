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

module.exports = { analyzeBlastRadius, defaultEdgesFor, buildAdjacencyList };
