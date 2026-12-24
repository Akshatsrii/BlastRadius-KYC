const test = require('node:test');
const assert = require('node:assert');
const express = require('express');
const { signServiceRequest, verifyServiceAuth } = require('./packages/shared/serviceAuth');
const { CircuitBreaker } = require('./packages/shared/circuitBreaker');

const svcSecret = 'service-hmac-secret-at-least-32-chars';

test('verifyServiceAuth accepts valid HMAC signature and rejects replay/tamper/missing headers', async (t) => {
  const app = express();
  app.use(
    express.json({
      verify: (req, _res, buf) => {
        req.rawBody = buf.toString('utf8');
      },
    })
  );
  app.post('/internal/ping', verifyServiceAuth(svcSecret), (req, res) => {
    res.json({ ok: true, caller: req.callerService });
  });

  const server = app.listen(0);
  t.after(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}`;

  // 1. Missing headers -> 401
  const noAuth = await fetch(`${base}/internal/ping`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: '{"a":1}',
  });
  assert.strictEqual(noAuth.status, 401);

  // 2. Valid signature -> 200
  const bodyString = '{"a":1}';
  const headers = signServiceRequest({
    serviceId: 'gateway',
    secret: svcSecret,
    method: 'POST',
    path: '/internal/ping',
    bodyString,
  });
  const okRes = await fetch(`${base}/internal/ping`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: bodyString,
  });
  assert.strictEqual(okRes.status, 200);
  assert.deepStrictEqual(await okRes.json(), { ok: true, caller: 'gateway' });

  // 3. Tampered body with original signature -> 403
  const tamperRes = await fetch(`${base}/internal/ping`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: '{"a":999}',
  });
  assert.strictEqual(tamperRes.status, 403);

  // 4. Expired timestamp replay -> 401
  const staleHeaders = signServiceRequest({
    serviceId: 'gateway',
    secret: svcSecret,
    method: 'POST',
    path: '/internal/ping',
    bodyString,
    timestamp: Date.now() - 120_000,
  });
  const staleRes = await fetch(`${base}/internal/ping`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...staleHeaders },
    body: bodyString,
  });
  assert.strictEqual(staleRes.status, 401);
});

test('CircuitBreaker opens after threshold failures and recovers after cooldown', async () => {
  const cb = new CircuitBreaker({ name: 'test-svc', failureThreshold: 2, cooldownMs: 40 });

  await assert.rejects(cb.exec(async () => { throw new Error('down1'); }), { message: 'down1' });
  assert.strictEqual(cb.state, 'CLOSED');

  await assert.rejects(cb.exec(async () => { throw new Error('down2'); }), { message: 'down2' });
  assert.strictEqual(cb.state, 'OPEN');

  await assert.rejects(cb.exec(async () => 'ok'), { status: 503 });

  await new Promise((r) => setTimeout(r, 55));
  const res = await cb.exec(async () => 'recovered');
  assert.strictEqual(res, 'recovered');
  assert.strictEqual(cb.state, 'CLOSED');
});
