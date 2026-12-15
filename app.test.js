const test = require('node:test');
const assert = require('node:assert');
const jwt = require('jsonwebtoken');
const createApp = require('./app');
const Scan = require('./models/Scan');
const Audit = require('./models/Audit');
const Task = require('./models/Task');
const { scan } = require('./scanner');
const fixes = require('./fixes');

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

test('auth, roles, tasks aur raw value leak', async (t) => {
  t.mock.method(Scan, 'create', async () => {});
  const updateManyCalls = [];
  t.mock.method(Task, 'updateMany', async (filter, update) => {
    updateManyCalls.push({ filter, update });
    return {};
  });
  t.mock.method(Task, 'updateOne', async () => ({}));
  t.mock.method(Audit, 'findOne', () => ({ sort: async () => null }));
  t.mock.method(Audit, 'create', async () => {});

  const server = createApp(secret, auditKey).listen(0);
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

  const res = await call('/scan', 'scanner', body);
  assert.strictEqual(res.status, 200);
  assert.ok(!(await res.text()).includes('ABCDE1234F'));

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

  // Admin task approval validation & status checks
  assert.strictEqual((await call('/tasks/bad-id/approve', 'admin', null, 'POST')).status, 400);

  const taskId = '507f1f77bcf86cd799439011';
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
});
