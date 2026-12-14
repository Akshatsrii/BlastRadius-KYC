const test = require('node:test');
const assert = require('node:assert');
const Audit = require('./models/Audit');
const { record, verify } = require('./audit');

const key = 'k'.repeat(32);

test('valid audit hash chain passes verification', async (t) => {
  const stored = [];
  t.mock.method(Audit, 'findOne', () => ({
    sort: async () => (stored.length ? stored[stored.length - 1] : null),
  }));
  t.mock.method(Audit, 'create', async (doc) => {
    stored.push(doc);
    return doc;
  });

  await record({ username: 'scanner1', action: 'POST /scan', status: 200 }, key);
  await record({ username: 'scanner1', action: 'GET /risk', status: 403 }, key);
  await record({ username: 'admin1', action: 'GET /risk', status: 200 }, key);

  assert.strictEqual(stored.length, 3);
  assert.strictEqual(verify(stored, key), -1);
});

test('detects tampered entry, deleted middle entry, and wrong key', async (t) => {
  const stored = [];
  t.mock.method(Audit, 'findOne', () => ({
    sort: async () => (stored.length ? stored[stored.length - 1] : null),
  }));
  t.mock.method(Audit, 'create', async (doc) => {
    stored.push(doc);
    return doc;
  });

  await record({ username: 'scanner1', action: 'POST /login', status: 200 }, key);
  await record({ username: 'scanner1', action: 'GET /risk', status: 403 }, key);
  await record({ username: 'admin1', action: 'GET /risk', status: 200 }, key);

  // Tamper middle entry status
  const tampered = stored.map((e) => ({ ...e }));
  tampered[1].status = 200;
  assert.strictEqual(verify(tampered, key), 1);

  // Delete middle entry (breaks prev link at index 1)
  const deletedMiddle = [stored[0], stored[2]];
  assert.strictEqual(verify(deletedMiddle, key), 1);

  // Wrong verification key
  assert.strictEqual(verify(stored, 'w'.repeat(32)), 0);
});
