const test = require('node:test');
const assert = require('node:assert');
const jwt = require('jsonwebtoken');
const createApp = require('./app');
const Scan = require('./models/Scan');
const Audit = require('./models/Audit');
const { scan } = require('./scanner');

const secret = 'x'.repeat(32);
const auditKey = 'y'.repeat(32);
const types = (t) => scan([t]).map((f) => f.type);

test('scanner', () => {
  assert.deepStrictEqual(types('PAN ABCDE1234F'), ['PAN']);
  assert.deepStrictEqual(types('pwd - abc123'), ['PASSWORD']);
  assert.deepStrictEqual(types('Order 123456789012'), []);
});

test('auth, roles aur raw value leak', async (t) => {
  t.mock.method(Scan, 'create', async () => {});
  t.mock.method(Audit, 'findOne', () => ({ sort: async () => null }));
  t.mock.method(Audit, 'create', async () => {});

  const server = createApp(secret, auditKey).listen(0);
  t.after(() => server.close());

  const call = (path, role, body) =>
    fetch(`http://127.0.0.1:${server.address().port}${path}`, {
      method: body ? 'POST' : 'GET',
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
  assert.strictEqual((await call('/audit/verify', 'scanner')).status, 403);
  const res = await call('/scan', 'scanner', body);
  assert.strictEqual(res.status, 200);
  assert.ok(!(await res.text()).includes('ABCDE1234F'));
});
