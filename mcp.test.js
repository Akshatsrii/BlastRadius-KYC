const test = require('node:test');
const assert = require('node:assert');
const { createMcpTools, buildMcpServer } = require('./mcp-server');

test('MCP scan_text tool returns risk and types without leaking raw PII', async () => {
  const tools = createMcpTools({ auditKey: 'a'.repeat(32) });
  const res = await tools.scan_text({ mails: ['PAN ABCDE1234F', 'pwd - Secret@99'] });
  const rawJson = res.content[0].text;

  assert.ok(!rawJson.includes('ABCDE1234F'));
  assert.ok(!rawJson.includes('Secret@99'));
  const parsed = JSON.parse(rawJson);
  assert.strictEqual(parsed.risk, 22);
  assert.deepStrictEqual(
    parsed.findings.map((f) => f.type),
    ['PAN', 'PASSWORD']
  );
});

test('MCP query_security_policy and get_blast_radius return grounded JSON', async () => {
  const tools = createMcpTools({
    auditKey: 'a'.repeat(32),
    ensureDb: async () => {
      throw new Error('offline');
    },
  });

  const ragRes = JSON.parse((await tools.query_security_policy({ query: 'PAN email retention', topK: 2 })).content[0].text);
  assert.strictEqual(ragRes.matches[0].id, 'POL-02');

  const graphRes = JSON.parse((await tools.get_blast_radius({ employeeId: 'emp-9' })).content[0].text);
  assert.strictEqual(graphRes.root, 'emp-9');
  assert.strictEqual(graphRes.usingDefaultTopology, true);
  assert.strictEqual(graphRes.maxHop, 3);

  const server = buildMcpServer({ auditKey: 'a'.repeat(32) });
  assert.ok(server);
  assert.strictEqual(typeof tools.run_triage_agent, 'function');

  const simRes = JSON.parse(
    (
      await tools.simulate_blast_cut({
        employeeId: 'emp-9',
        cutEdges: [{ from: 'mailbox:emp-9', to: 'drive:branch-kyc-uploads' }],
      })
    ).content[0].text
  );
  assert.strictEqual(simRes.reduction.recordsSaved, 5150);

  const redactRes = JSON.parse(
    (await tools.redact_text({ mails: ['PAN ABCDE1234F'] })).content[0].text
  );
  assert.strictEqual(redactRes.totalRedacted, 1);
  assert.strictEqual(redactRes.redactedMails[0], 'PAN [REDACTED:PAN]');
});
