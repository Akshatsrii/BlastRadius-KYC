const test = require('node:test');
const assert = require('node:assert');
const jwt = require('jsonwebtoken');
const createApp = require('./app');
const Scan = require('./models/Scan');
const Audit = require('./models/Audit');
const Task = require('./models/Task');
const AccessEdge = require('./models/AccessEdge');
const { scan } = require('./scanner');
const fixes = require('./fixes');
const draftReminder = require('./assist');

const secret = 'x'.repeat(32);
const auditKey = 'y'.repeat(32);
const types = (t) => scan([t]).map((f) => f.type);

test('scanner', () => {
  assert.deepStrictEqual(types('PAN ABCDE1234F'), ['PAN']);
  assert.deepStrictEqual(types('pwd - abc123'), ['PASSWORD']);
  assert.deepStrictEqual(types('Order 123456789012'), []);
});

test('fixes deduplicates by finding type', () => {
  const result = fixes([
    { type: 'PAN', weight: 7 },
    { type: 'PAN', weight: 7 },
    { type: 'PASSWORD', weight: 15 },
  ]);
  assert.strictEqual(result.length, 2);
  assert.deepStrictEqual(result.map((r) => r.type), ['PAN', 'PASSWORD']);
});

test('assist draftReminder sends only finding counts and policy citations to LLM', async () => {
  let capturedParams;
  const fakeClient = {
    messages: {
      create: async (params) => {
        capturedParams = params;
        return {
          content: [
            { type: 'text', text: 'Please remove exposed sensitive items ' },
            { type: 'tool_use', id: 'ignored' },
            { type: 'text', text: 'from your mailbox. Thank you.' },
          ],
        };
      },
    },
  };

  const out = await draftReminder(
    [{ type: 'PAN' }, { type: 'PAN' }, { type: 'PASSWORD' }],
    fakeClient,
    [{ id: 'POL-02', title: 'PAN Retention', content: 'Mask PAN in CRM.' }]
  );
  assert.strictEqual(out, 'Please remove exposed sensitive items from your mailbox. Thank you.');
  assert.ok(capturedParams.messages[0].content.includes('{"PAN":2,"PASSWORD":1}'));
  assert.ok(capturedParams.messages[0].content.includes('[POL-02]'));

  const prevKey = process.env.ANTHROPIC_API_KEY;
  const prevGem = process.env.GEMINI_API_KEY;
  delete process.env.ANTHROPIC_API_KEY;
  delete process.env.GEMINI_API_KEY;
  await assert.rejects(draftReminder([{ type: 'PAN' }]), { status: 503 });
  if (prevKey !== undefined) process.env.ANTHROPIC_API_KEY = prevKey;
  if (prevGem !== undefined) process.env.GEMINI_API_KEY = prevGem;
});

test('auth, roles, tasks, cache, RAG, OCR, blast-radius and zero raw PII leak', async (t) => {
  t.mock.method(Scan, 'create', async () => {});
  t.mock.method(Scan, 'aggregate', async () => [
    { _id: 'emp-1', risk: 7, findings: [{ type: 'PAN', weight: 7 }], scannedAt: new Date().toISOString() },
  ]);
  t.mock.method(Scan, 'findOne', () => ({
    sort: () => ({ lean: async () => ({ risk: 7, findings: [{ type: 'PAN', weight: 7 }] }) }),
  }));
  t.mock.method(AccessEdge, 'find', () => ({ lean: async () => [] }));

  const updateManyCalls = [];
  t.mock.method(Task, 'updateMany', async (filter, update) => {
    updateManyCalls.push({ filter, update });
    return {};
  });
  const bulkCalls = [];
  t.mock.method(Task, 'bulkWrite', async (ops) => {
    bulkCalls.push(ops);
    return {};
  });
  t.mock.method(Audit, 'findOne', () => ({ sort: async () => null }));
  t.mock.method(Audit, 'create', async () => {});

  const server = createApp(secret, auditKey, {
    draft: async (items, _c, cites) => `Reminder for ${items[0].type} (${cites[0]?.id})`,
    scanImage: async () => ({ confidence: 88, findings: [{ type: 'PAN', weight: 7 }] }),
  }).listen(0);
  t.after(() => server.close());

  const call = (path, role, body, method) =>
    fetch(`http://127.0.0.1:${server.address().port}${path}`, {
      method: method || (body ? 'POST' : 'GET'),
      headers: {
        'Content-Type': 'application/json',
        ...(role && {
          Authorization: `Bearer ${jwt.sign({ username: `${role}1`, role }, secret)}`,
        }),
      },
      body: body && JSON.stringify(body),
    });

  const body = { employeeId: 'emp-1', mails: ['PAN ABCDE1234F'] };
  assert.strictEqual((await call('/scan', null, body)).status, 401);
  assert.strictEqual((await call('/risk', 'scanner')).status, 403);
  assert.strictEqual((await call('/tasks', 'scanner')).status, 403);
  assert.strictEqual((await call('/audit/verify', 'scanner')).status, 403);
  assert.strictEqual((await call('/blast-radius/emp-1', 'scanner')).status, 403);

  // Cache MISS -> HIT -> invalidated by POST /scan + Security headers
  const rMiss = await call('/risk', 'admin');
  assert.strictEqual(rMiss.status, 200);
  assert.strictEqual(rMiss.headers.get('x-cache'), 'MISS');
  assert.strictEqual(rMiss.headers.get('x-content-type-options'), 'nosniff');
  assert.strictEqual(rMiss.headers.get('x-frame-options'), 'DENY');
  assert.ok(rMiss.headers.get('x-request-id'));
  const rHit = await call('/risk', 'admin');
  assert.strictEqual(rHit.headers.get('x-cache'), 'HIT');

  const res = await call('/scan', 'scanner', body);
  assert.strictEqual(res.status, 200);
  assert.ok(!(await res.text()).includes('ABCDE1234F'));
  assert.strictEqual(bulkCalls.length, 1);

  const rAfterScan = await call('/risk', 'admin');
  assert.strictEqual(rAfterScan.headers.get('x-cache'), 'MISS');

  // Verify rescan updates approved tasks (missing -> verified, still present -> pending)
  assert.strictEqual(updateManyCalls.length, 2);
  assert.deepStrictEqual(updateManyCalls[0], {
    filter: { employeeId: 'emp-1', status: 'approved', type: { $nin: ['PAN'] } },
    update: { status: 'verified' },
  });
  assert.deepStrictEqual(updateManyCalls[1], {
    filter: { employeeId: 'emp-1', status: 'approved', type: { $in: ['PAN'] } },
    update: { status: 'pending', $unset: { approvedBy: 1 } },
  });

  // Async background scan queue + job status polling
  const asyncRes = await call('/scan/async', 'scanner', body);
  assert.strictEqual(asyncRes.status, 202);
  const { jobId } = await asyncRes.json();
  await new Promise((r) => setTimeout(r, 40));
  const jobRes = await call(`/jobs/${jobId}`, 'scanner');
  assert.strictEqual(jobRes.status, 200);
  assert.strictEqual((await jobRes.json()).status, 'completed');

  // OCR image scan route (magic-byte validation + valid PNG)
  const badImgRes = await call('/scan/image', 'scanner', {
    employeeId: 'emp-1',
    imageBase64: Buffer.from('not-an-image-payload').toString('base64'),
  });
  assert.strictEqual(badImgRes.status, 400);

  const validPngHeader = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const imgRes = await call('/scan/image', 'scanner', {
    employeeId: 'emp-1',
    imageBase64: Buffer.concat([validPngHeader, Buffer.from('fake-png-body')]).toString('base64'),
  });
  assert.strictEqual(imgRes.status, 200);
  const imgData = await imgRes.json();
  assert.strictEqual(imgData.confidence, 88);
  assert.strictEqual(imgData.risk, 7);

  // Blast radius & Policy RAG routes
  const brRes = await call('/blast-radius/emp-1', 'admin');
  assert.strictEqual(brRes.status, 200);
  const brData = await brRes.json();
  assert.strictEqual(brData.root, 'emp-1');
  assert.strictEqual(brData.scanRisk, 7);

  const ragRes = await call('/rag/query', 'admin', { query: 'Aadhaar vault retention' });
  assert.strictEqual(ragRes.status, 200);
  assert.strictEqual((await ragRes.json()).matches[0].id, 'POL-01');

  // Admin task approval & draft validation checks
  assert.strictEqual((await call('/tasks/bad-id/approve', 'admin', null, 'POST')).status, 400);
  assert.strictEqual((await call('/tasks/bad-id/draft', 'admin', null, 'POST')).status, 400);

  const taskId = '507f1f77bcf86cd799439011';
  assert.strictEqual((await call(`/tasks/${taskId}/draft`, 'scanner', null, 'POST')).status, 403);

  t.mock.method(Task, 'findById', async (id) =>
    id === taskId ? { _id: taskId, employeeId: 'emp-1', type: 'PAN', action: 'Mask PAN' } : null
  );
  const draftOk = await call(`/tasks/${taskId}/draft`, 'admin', null, 'POST');
  assert.strictEqual(draftOk.status, 200);
  const draftPayload = await draftOk.json();
  assert.ok(draftPayload.draft.startsWith('Reminder for PAN'));
  assert.ok(draftPayload.citations.length >= 1);
  assert.strictEqual(
    (await call('/tasks/507f1f77bcf86cd799439012/draft', 'admin', null, 'POST')).status,
    404
  );

  t.mock.method(Task, 'findOneAndUpdate', async (query) =>
    query._id === taskId
      ? { _id: taskId, employeeId: 'emp-1', type: 'PAN', status: 'approved', approvedBy: 'admin1' }
      : null
  );

  const approveOk = await call(`/tasks/${taskId}/approve`, 'admin', null, 'POST');
  assert.strictEqual(approveOk.status, 200);
  const approved = await approveOk.json();
  assert.strictEqual(approved.status, 'approved');
  assert.strictEqual(approved.approvedBy, 'admin1');

  const approveMissing = await call('/tasks/507f1f77bcf86cd799439012/approve', 'admin', null, 'POST');
  assert.strictEqual(approveMissing.status, 404);

  // Metrics, Prometheus, and CSV Audit Export
  assert.strictEqual((await call('/metrics', 'scanner')).status, 403);
  const metricsRes = await call('/metrics', 'admin');
  assert.strictEqual(metricsRes.status, 200);
  const metricsBody = await metricsRes.json();
  assert.ok(metricsBody.requests.total >= 1);
  assert.ok(typeof metricsBody.latencyMs.p95 === 'number');

  const promRes = await call('/metrics/prometheus', 'admin');
  assert.strictEqual(promRes.status, 200);
  assert.ok((await promRes.text()).includes('blastradius_requests_total'));

  t.mock.method(Audit, 'find', () => ({
    sort: () => ({
      select: () => ({
        lean: async () => [
          { seq: 1, username: 'admin1', action: 'GET /risk', status: 200, at: '2026-01-01T00:00:00Z', prev: '', hash: 'abc' },
        ],
      }),
    }),
  }));
  const csvRes = await call('/audit/export?format=csv', 'admin');
  assert.strictEqual(csvRes.status, 200);
  const csvText = await csvRes.text();
  assert.ok(csvText.startsWith('seq,username,action,status,at,prev,hash'));
  assert.ok(csvText.includes('1,admin1,GET /risk,200'));

  // Employee risk history & spike detection
  assert.strictEqual((await call('/risk/emp-1/history', 'scanner')).status, 403);
  t.mock.method(Scan, 'find', () => ({
    sort: () => ({
      limit: () => ({
        select: () => ({
          lean: async () => [
            { risk: 0, findings: [], createdAt: '2026-12-20T00:00:00Z' },
            { risk: 22, findings: [{ type: 'PAN', weight: 7 }, { type: 'PASSWORD', weight: 15 }], createdAt: '2026-12-21T00:00:00Z' },
          ],
        }),
      }),
    }),
  }));
  const histRes = await call('/risk/emp-1/history', 'admin');
  assert.strictEqual(histRes.status, 200);
  const hist = await histRes.json();
  assert.strictEqual(hist.latestRisk, 22);
  assert.strictEqual(hist.delta, 22);
  assert.strictEqual(hist.spike, true);
  assert.strictEqual(hist.history.length, 2);

  // What-If blast cut simulation, edge delete, compliance posture, 4-eyes co-approve & reject
  const simRes = await call('/blast-radius/emp-1/simulate', 'admin', {
    cutEdges: [{ from: 'mailbox:emp-1', to: 'drive:branch-kyc-uploads' }],
  });
  assert.strictEqual(simRes.status, 200);
  const simData = await simRes.json();
  assert.strictEqual(simData.reduction.recordsSaved, 5150);

  t.mock.method(AccessEdge, 'findOneAndDelete', async () => null);
  assert.strictEqual(
    (await call('/graph/edges', 'admin', { from: 'a', to: 'b' }, 'DELETE')).status,
    404
  );

  t.mock.method(Audit, 'find', () => ({
    sort: () => ({ lean: async () => [] }),
  }));
  t.mock.method(Task, 'find', () => ({
    select: () => ({ lean: async () => [{ status: 'pending', slaDueAt: new Date(Date.now() + 3600_000) }] }),
  }));
  const compRes = await call('/compliance/posture', 'admin');
  assert.strictEqual(compRes.status, 200);
  const compData = await compRes.json();
  assert.ok(typeof compData.score === 'number');
  assert.strictEqual(compData.affectedEmployees, 1);

  // 4-eyes co-approval rejects same admin (409) and allows distinct admin (200)
  let savedSecond = null;
  t.mock.method(Task, 'findById', async (id) =>
    id === taskId
      ? {
          _id: taskId,
          status: 'approved',
          approvedBy: 'admin1',
          secondApprovedBy: null,
          save: async function save() {
            savedSecond = this.secondApprovedBy;
          },
        }
      : null
  );
  assert.strictEqual((await call(`/tasks/${taskId}/co-approve`, 'admin', null, 'POST')).status, 409);

  const admin2Res = await fetch(`http://127.0.0.1:${server.address().port}/tasks/${taskId}/co-approve`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${jwt.sign({ username: 'admin2', role: 'admin' }, secret)}`,
    },
  });
  assert.strictEqual(admin2Res.status, 200);
  assert.strictEqual(savedSecond, 'admin2');

  t.mock.method(Task, 'findOneAndUpdate', async () => ({
    _id: taskId,
    status: 'rejected',
    rejectionReason: 'False positive',
  }));
  const rejectRes = await call(`/tasks/${taskId}/reject`, 'admin', { reason: 'False positive' });
  assert.strictEqual(rejectRes.status, 200);
  assert.strictEqual((await rejectRes.json()).status, 'rejected');

  const redactRes = await call('/scan/redact', 'scanner', {
    mails: ['PAN ABCDE1234F and pwd - Pass@99'],
  });
  assert.strictEqual(redactRes.status, 200);
  const redactData = await redactRes.json();
  assert.strictEqual(redactData.totalRedacted, 2);
  assert.ok(!redactData.redactedMails[0].includes('ABCDE1234F'));
  assert.ok(redactData.redactedMails[0].includes('[REDACTED:PAN]'));

  const fs = require('fs');
  const path = require('path');
  if (fs.existsSync(path.join(__dirname, 'client', 'dist', 'index.html'))) {
    const uiRes = await fetch(`http://127.0.0.1:${server.address().port}/`, {
      headers: { Accept: 'text/html' },
    });
    assert.strictEqual(uiRes.status, 200);
    assert.ok(uiRes.headers.get('content-security-policy').includes("default-src 'self'"));
    assert.ok((await uiRes.text()).includes('BlastRadius'));
  }
});
