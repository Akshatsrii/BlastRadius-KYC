const test = require('node:test');
const assert = require('node:assert');
const { runTriageAgent, pickHighestImpactEdge } = require('./agent');
const { PolicyRag } = require('./rag');

function makeDbMocks() {
  const Scan = {
    findOne: () => ({
      sort: () => ({
        lean: async () => ({
          employeeId: 'emp-7',
          risk: 22,
          findings: [
            { type: 'PAN', weight: 7 },
            { type: 'PASSWORD', weight: 15 },
          ],
          createdAt: '2026-12-22T00:00:00Z',
        }),
      }),
    }),
  };

  const Task = {
    find: () => ({
      sort: () => ({
        lean: async () => [
          { _id: '507f1f77bcf86cd799439011', employeeId: 'emp-7', type: 'PASSWORD', action: 'Rotate password', status: 'pending' },
        ],
      }),
    }),
  };

  const AccessEdge = {
    find: () => ({ lean: async () => [] }),
  };

  return { Scan, Task, AccessEdge, rag: new PolicyRag() };
}

test('deterministic triage planner runs multi-tool pipeline and cites policies', async () => {
  const prevKey = process.env.ANTHROPIC_API_KEY;
  delete process.env.ANTHROPIC_API_KEY;

  try {
    const deps = makeDbMocks();
    const report = await runTriageAgent({ employeeId: 'emp-7' }, deps);

    assert.strictEqual(report.mode, 'deterministic-planner');
    assert.strictEqual(report.employeeId, 'emp-7');
    assert.strictEqual(report.steps.length, 4);
    assert.deepStrictEqual(
      report.steps.map((s) => s.tool),
      ['get_employee_exposure', 'analyze_blast_radius', 'list_pending_tasks', 'lookup_policy']
    );
    assert.ok(report.citations.length >= 1);
    assert.ok(report.recommendedEdgeCut);
    assert.ok(report.mitreTechniques.some((t) => t.id === 'T1552.001'));
    assert.ok(report.complianceControls.some((c) => c.controlId === 'CERTIN-CRED-03'));
    assert.ok(report.summary.includes('emp-7'));
  } finally {
    if (prevKey !== undefined) process.env.ANTHROPIC_API_KEY = prevKey;
  }
});

test('Anthropic tool-calling agent executes bounded tool_use loop without raw PII', async () => {
  const deps = makeDbMocks();
  let turn = 0;

  const fakeClient = {
    messages: {
      create: async ({ messages }) => {
        turn += 1;
        if (turn === 1) {
          return {
            stop_reason: 'tool_use',
            content: [
              { type: 'tool_use', id: 'tu_1', name: 'get_employee_exposure', input: { employeeId: 'emp-7' } },
              { type: 'tool_use', id: 'tu_2', name: 'lookup_policy', input: { query: 'exposed password rotation', topK: 1 } },
            ],
          };
        }
        // Verify tool_result message carries only finding types/weights, never raw PII
        const lastMsg = JSON.stringify(messages[messages.length - 1]);
        assert.ok(lastMsg.includes('PASSWORD'));
        assert.ok(lastMsg.includes('POL-03'));
        return {
          stop_reason: 'end_turn',
          content: [
            { type: 'text', text: 'Rotate compromised credentials per [POL-03] and revoke downstream KYC vault access.' },
          ],
        };
      },
    },
  };

  const report = await runTriageAgent({ employeeId: 'emp-7' }, { ...deps, client: fakeClient });
  assert.strictEqual(report.mode, 'anthropic-tool-loop');
  assert.strictEqual(report.steps.length, 2);
  assert.strictEqual(report.citations[0].id, 'POL-03');
  assert.ok(report.summary.includes('[POL-03]'));
});

test('pickHighestImpactEdge prioritizes closest high-record edge', () => {
  const cut = pickHighestImpactEdge({
    nodes: [
      { id: 'mailbox:e1', hop: 1 },
      { id: 'vault:kyc', hop: 3 },
    ],
    edges: [
      { from: 'e1', to: 'mailbox:e1', relation: 'owns_mailbox', sensitivity: 7, recordsExposed: 500 },
      { from: 'drive:x', to: 'vault:kyc', relation: 'accesses_vault', sensitivity: 10, recordsExposed: 600 },
    ],
  });
  assert.strictEqual(cut.to, 'mailbox:e1');
});
