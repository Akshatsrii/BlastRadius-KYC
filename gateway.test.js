const test = require('node:test');
const assert = require('node:assert');
const jwt = require('jsonwebtoken');
const { createGatewayApp } = require('./microservices/gateway/index');
const { createScannerServiceApp } = require('./microservices/scanner-svc/index');
const { createAiRagServiceApp } = require('./microservices/ai-rag-svc/index');
const { createAuditServiceApp } = require('./microservices/audit-svc/index');
const Scan = require('./models/Scan');
const Task = require('./models/Task');
const VaultToken = require('./models/VaultToken');
const AccessEdge = require('./models/AccessEdge');
const Audit = require('./models/Audit');

const secret = 'j'.repeat(32);
const auditKey = 'a'.repeat(32);
const serviceSecret = 's'.repeat(32);
const vaultKey = 'v'.repeat(32);

test('Banking API Gateway orchestrates 3 zero-trust microservices and trips circuit breaker on failure', async (t) => {
  const prevGem = process.env.GEMINI_API_KEY;
  const prevAnt = process.env.ANTHROPIC_API_KEY;
  delete process.env.GEMINI_API_KEY;
  delete process.env.ANTHROPIC_API_KEY;
  t.after(() => {
    if (prevGem !== undefined) process.env.GEMINI_API_KEY = prevGem;
    if (prevAnt !== undefined) process.env.ANTHROPIC_API_KEY = prevAnt;
  });

  const storedAudits = [];
  t.mock.method(Audit, 'findOne', () => ({
    sort: async () => (storedAudits.length ? storedAudits[storedAudits.length - 1] : null),
  }));
  t.mock.method(Audit, 'create', async (doc) => {
    storedAudits.push(doc);
    return doc;
  });
  t.mock.method(Audit, 'find', () => ({ sort: () => ({ lean: async () => storedAudits }) }));

  t.mock.method(Scan, 'create', async () => {});
  t.mock.method(Scan, 'aggregate', async () => [
    { _id: 'emp-gw', risk: 7, findings: [{ type: 'PAN', weight: 7 }], scannedAt: new Date().toISOString() },
  ]);
  t.mock.method(Scan, 'findOne', () => ({
    sort: () => ({ lean: async () => ({ risk: 7, findings: [{ type: 'PAN', weight: 7 }] }) }),
  }));
  t.mock.method(Task, 'updateMany', async () => ({}));
  t.mock.method(Task, 'bulkWrite', async () => ({}));
  t.mock.method(Task, 'find', () => ({
    sort: () => ({ lean: async () => [] }),
    select: () => ({ lean: async () => [] }),
  }));
  t.mock.method(VaultToken, 'bulkWrite', async () => ({}));
  t.mock.method(AccessEdge, 'find', () => ({ lean: async () => [] }));

  const auditSrv = createAuditServiceApp({ auditKey, serviceSecret }).listen(0);
  const scanSrv = createScannerServiceApp({ serviceSecret, vaultKey }).listen(0);
  const aiSrv = createAiRagServiceApp({ serviceSecret }).listen(0);
  t.after(() => {
    auditSrv.close();
    scanSrv.close();
    aiSrv.close();
  });

  const gwSrv = createGatewayApp({
    secret,
    serviceSecret,
    vaultKey,
    scannerUrl: `http://127.0.0.1:${scanSrv.address().port}`,
    aiRagUrl: `http://127.0.0.1:${aiSrv.address().port}`,
    auditUrl: `http://127.0.0.1:${auditSrv.address().port}`,
  }).listen(0);
  t.after(() => gwSrv.close());

  const gwBase = `http://127.0.0.1:${gwSrv.address().port}`;
  const scannerToken = jwt.sign({ username: 'scanner1', role: 'scanner' }, secret);
  const adminToken = jwt.sign({ username: 'admin1', role: 'admin' }, secret);

  // 1. Gateway -> scanner-svc (zero-trust HMAC signed)
  const scanRes = await fetch(`${gwBase}/scan`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${scannerToken}` },
    body: JSON.stringify({ employeeId: 'emp-gw', mails: ['PAN ABCDE1234F'] }),
  });
  assert.strictEqual(scanRes.status, 200);
  assert.strictEqual((await scanRes.json()).risk, 7);

  // 2. Gateway -> ai-rag-svc
  const triageRes = await fetch(`${gwBase}/agent/triage`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
    body: JSON.stringify({ employeeId: 'emp-gw' }),
  });
  assert.strictEqual(triageRes.status, 200);
  assert.strictEqual((await triageRes.json()).steps.length, 4);

  // 3. Gateway -> audit-svc
  await new Promise((r) => setTimeout(r, 40));
  const auditRes = await fetch(`${gwBase}/audit/verify`, {
    headers: { Authorization: `Bearer ${adminToken}` },
  });
  assert.strictEqual(auditRes.status, 200);
  const auditData = await auditRes.json();
  assert.ok(auditData.entries >= 2);
  assert.strictEqual(auditData.firstBadIndex, -1);

  // 3b. Gateway -> scanner-svc compliance posture & ai-rag-svc simulation
  const compRes = await fetch(`${gwBase}/compliance/posture`, {
    headers: { Authorization: `Bearer ${adminToken}` },
  });
  assert.strictEqual(compRes.status, 200);
  assert.ok(typeof (await compRes.json()).score === 'number');

  const simRes = await fetch(`${gwBase}/blast-radius/emp-gw/simulate`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
    body: JSON.stringify({ cutEdges: [{ from: 'mailbox:emp-gw', to: 'drive:branch-kyc-uploads' }] }),
  });
  assert.strictEqual(simRes.status, 200);
  assert.strictEqual((await simRes.json()).reduction.recordsSaved, 5150);

  const redactRes = await fetch(`${gwBase}/scan/redact`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${scannerToken}` },
    body: JSON.stringify({ mails: ['PAN ABCDE1234F'] }),
  });
  assert.strictEqual(redactRes.status, 200);
  assert.strictEqual((await redactRes.json()).redactedMails[0], 'PAN [REDACTED:PAN]');

  const proofRes = await fetch(`${gwBase}/audit/proof`, {
    headers: { Authorization: `Bearer ${adminToken}` },
  });
  assert.strictEqual(proofRes.status, 200);
  assert.strictEqual((await proofRes.json()).merkleRoot.length, 64);

  // 4. Close ai-rag-svc -> CircuitBreaker opens after 3 failures and returns 503 fast
  await new Promise((resolve) => aiSrv.close(resolve));
  for (let i = 0; i < 3; i += 1) {
    const r = await fetch(`${gwBase}/rag/query`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
      body: '{"query":"Aadhaar"}',
    });
    assert.strictEqual(r.status, 503);
  }
  const healthRes = await (await fetch(`${gwBase}/health`)).json();
  assert.strictEqual(healthRes.circuits.aiRag.state, 'OPEN');

  const apiHealth = await (await fetch(`${gwBase}/api/health`)).json();
  assert.strictEqual(apiHealth.service, 'gateway');
});

test('Gateway resolves runtime Vercel service binding URLs from process.env and /api prefix', async (t) => {
  const auditSrv = createAuditServiceApp({ auditKey, serviceSecret }).listen(0);
  const scanSrv = createScannerServiceApp({ serviceSecret, vaultKey }).listen(0);
  const aiSrv = createAiRagServiceApp({ serviceSecret }).listen(0);
  t.after(() => {
    auditSrv.close();
    scanSrv.close();
    aiSrv.close();
  });

  t.mock.method(Scan, 'create', async () => {});
  t.mock.method(Scan, 'aggregate', async () => []);
  t.mock.method(Task, 'updateMany', async () => ({}));
  t.mock.method(Task, 'bulkWrite', async () => ({}));
  t.mock.method(VaultToken, 'bulkWrite', async () => ({}));
  t.mock.method(Audit, 'findOne', () => ({ sort: async () => null }));
  t.mock.method(Audit, 'create', async () => {});

  const prevScanner = process.env.SCANNER_SVC_URL;
  const prevAi = process.env.AI_RAG_SVC_URL;
  const prevAudit = process.env.AUDIT_SVC_URL;
  t.after(() => {
    if (prevScanner === undefined) delete process.env.SCANNER_SVC_URL;
    else process.env.SCANNER_SVC_URL = prevScanner;
    if (prevAi === undefined) delete process.env.AI_RAG_SVC_URL;
    else process.env.AI_RAG_SVC_URL = prevAi;
    if (prevAudit === undefined) delete process.env.AUDIT_SVC_URL;
    else process.env.AUDIT_SVC_URL = prevAudit;
  });

  const gwApp = createGatewayApp({ secret, serviceSecret, vaultKey, redisUrl: '' });
  const gwSrv = gwApp.listen(0);
  t.after(async () => {
    await gwApp.locals.closeStores();
    gwSrv.close();
  });

  process.env.SCANNER_SVC_URL = `http://127.0.0.1:${scanSrv.address().port}/`;
  process.env.AI_RAG_SVC_URL = `http://127.0.0.1:${aiSrv.address().port}/`;
  process.env.AUDIT_SVC_URL = `http://127.0.0.1:${auditSrv.address().port}/`;

  const userToken = jwt.sign({ username: 'vercel-user', role: 'user' }, secret);
  const scanRes = await fetch(`http://127.0.0.1:${gwSrv.address().port}/api/scan`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${userToken}` },
    body: JSON.stringify({ employeeId: 'spoofed-id', mails: ['PAN ABCDE1234F'] }),
  });
  assert.strictEqual(scanRes.status, 200);
  assert.strictEqual((await scanRes.json()).risk, 7);
});
