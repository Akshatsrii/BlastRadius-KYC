const test = require('node:test');
const assert = require('node:assert');
const { createAuditServiceApp } = require('./microservices/audit-svc/index');
const { signServiceRequest } = require('./packages/shared/serviceAuth');
const Audit = require('./models/Audit');

const auditKey = 'a'.repeat(32);
const serviceSecret = 's'.repeat(32);

test('audit-svc enforces zero-trust HMAC auth and verifies chain', async (t) => {
  const stored = [];
  t.mock.method(Audit, 'findOne', () => ({
    sort: async () => (stored.length ? stored[stored.length - 1] : null),
  }));
  t.mock.method(Audit, 'create', async (doc) => {
    stored.push(doc);
    return doc;
  });
  t.mock.method(Audit, 'find', () => ({
    sort: () => ({
      lean: async () => stored,
    }),
  }));

  const server = createAuditServiceApp({ auditKey, serviceSecret }).listen(0);
  t.after(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}`;

  // Direct unsigned call rejected
  const unauth = await fetch(`${base}/internal/audit/verify`);
  assert.strictEqual(unauth.status, 401);

  // Signed record call succeeds
  const bodyString = JSON.stringify({ username: 'admin1', action: 'GET /risk', status: 200 });
  const recHeaders = signServiceRequest({
    serviceId: 'gateway',
    secret: serviceSecret,
    method: 'POST',
    path: '/internal/audit/record',
    bodyString,
  });
  const recRes = await fetch(`${base}/internal/audit/record`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...recHeaders },
    body: bodyString,
  });
  assert.strictEqual(recRes.status, 202);

  // Signed verify call passes
  const verHeaders = signServiceRequest({
    serviceId: 'gateway',
    secret: serviceSecret,
    method: 'GET',
    path: '/internal/audit/verify',
  });
  const verRes = await fetch(`${base}/internal/audit/verify`, { headers: verHeaders });
  assert.strictEqual(verRes.status, 200);
  const verData = await verRes.json();
  assert.strictEqual(verData.entries, 1);
  assert.strictEqual(verData.firstBadIndex, -1);
});
