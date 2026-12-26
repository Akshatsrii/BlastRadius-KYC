const test = require('node:test');
const assert = require('node:assert');
const { createScannerServiceApp } = require('./microservices/scanner-svc/index');
const { signServiceRequest } = require('./packages/shared/serviceAuth');
const Scan = require('./models/Scan');
const Task = require('./models/Task');
const VaultToken = require('./models/VaultToken');

const serviceSecret = 's'.repeat(32);
const vaultKey = 'v'.repeat(32);

test('scanner-svc enforces zero-trust HMAC auth and writes AES-256-GCM vault tokens', async (t) => {
  t.mock.method(Scan, 'create', async () => {});
  t.mock.method(Task, 'updateMany', async () => ({}));
  t.mock.method(Task, 'bulkWrite', async () => ({}));

  const vaultOps = [];
  t.mock.method(VaultToken, 'bulkWrite', async (ops) => {
    vaultOps.push(...ops);
    return {};
  });

  const server = createScannerServiceApp({ serviceSecret, vaultKey }).listen(0);
  t.after(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}`;

  // Unsigned request blocked
  const unauth = await fetch(`${base}/internal/scan`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: '{"employeeId":"e1","mails":["PAN ABCDE1234F"]}',
  });
  assert.strictEqual(unauth.status, 401);

  // Signed scan request succeeds & encrypts metadata into VaultToken
  const bodyString = JSON.stringify({ employeeId: 'e1', mails: ['PAN ABCDE1234F'] });
  const headers = signServiceRequest({
    serviceId: 'gateway',
    secret: serviceSecret,
    method: 'POST',
    path: '/internal/scan',
    bodyString,
  });
  const okRes = await fetch(`${base}/internal/scan`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: bodyString,
  });
  assert.strictEqual(okRes.status, 200);
  const data = await okRes.json();
  assert.strictEqual(data.risk, 7);
  assert.strictEqual(vaultOps.length, 1);
  assert.ok(vaultOps[0].updateOne.update.$set.metaEnc.startsWith('v2:'));
  assert.ok(!JSON.stringify(vaultOps).includes('ABCDE1234F'));
});
