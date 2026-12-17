const test = require('node:test');
const assert = require('node:assert');
const { analyzeBlastRadius } = require('./graph');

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
