const test = require('node:test');
const assert = require('node:assert');
const { analyzeBlastRadius, simulateEdgeCuts, rankOptimalCuts } = require('./graph');

test('BFS computes shortest paths, hop decay blast score, and avoids cycles', () => {
  const edges = [
    { from: 'emp-1', to: 'mailbox:emp-1', toType: 'mailbox', relation: 'owns_mailbox', sensitivity: 6, recordsExposed: 100 },
    { from: 'mailbox:emp-1', to: 'drive:kyc', toType: 'shared_drive', relation: 'reads_drive', sensitivity: 8, recordsExposed: 500 },
    { from: 'emp-1', to: 'drive:kyc', toType: 'shared_drive', relation: 'reads_drive', sensitivity: 8, recordsExposed: 500 },
    // Cycle back to emp-1 must not loop forever
    { from: 'drive:kyc', to: 'emp-1', toType: 'employee', relation: 'reads_drive', sensitivity: 5, recordsExposed: 0 },
  ];

  const result = analyzeBlastRadius('emp-1', edges);
  assert.strictEqual(result.usingDefaultTopology, false);
  assert.strictEqual(result.reachableCount, 2);
  assert.strictEqual(result.maxHop, 1);
  assert.strictEqual(result.totalRecordsExposed, 600);

  const driveNode = result.nodes.find((n) => n.id === 'drive:kyc');
  assert.deepStrictEqual(driveNode.shortestPath, ['emp-1', 'drive:kyc']);
});

test('falls back to default banking topology when custom edges are empty', () => {
  const result = analyzeBlastRadius('loan.officer', []);
  assert.strictEqual(result.usingDefaultTopology, true);
  assert.strictEqual(result.maxHop, 3);
  assert.strictEqual(result.reachableCount, 3);
  assert.ok(result.totalRecordsExposed > 1000);
});

test('simulateEdgeCuts quantifies exact record reduction and ranks optimal cuts', () => {
  const sim = simulateEdgeCuts('loan.officer', [], [
    { from: 'mailbox:loan.officer', to: 'drive:branch-kyc-uploads' },
  ]);
  assert.strictEqual(sim.before.totalRecordsExposed, 5330);
  assert.strictEqual(sim.after.totalRecordsExposed, 180);
  assert.strictEqual(sim.reduction.recordsSaved, 5150);
  assert.ok(sim.reduction.recordsSavedPct > 96);
  assert.deepStrictEqual(sim.reduction.severedNodeIds, [
    'drive:branch-kyc-uploads',
    'vault:retail-aadhaar-pan',
  ]);
  assert.strictEqual(sim.rankedRecommendations.length, 3);
  assert.strictEqual(sim.rankedRecommendations[0].from, 'loan.officer');

  const topCuts = rankOptimalCuts('loan.officer', [], 4, 2);
  assert.strictEqual(topCuts.length, 2);
  assert.strictEqual(topCuts[0].recordsSaved, 5330);
});
