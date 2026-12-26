const test = require('node:test');
const assert = require('node:assert');
const Audit = require('./models/Audit');
const { record, verify, computeMerkleRoot, buildAuditProof } = require('./audit');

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
  assert.deepStrictEqual(stored.map((e) => e.seq), [1, 2, 3]);
  assert.strictEqual(verify(stored, key), -1);
});

test('retries on E11000 duplicate seq race and succeeds', async (t) => {
  const stored = [{ seq: 1, prev: '', username: 'a', action: 'POST /login', status: 200, at: 't1', hash: 'h1' }];
  let firstAttempt = true;

  t.mock.method(Audit, 'findOne', () => ({
    sort: async () => stored[stored.length - 1],
  }));
  t.mock.method(Audit, 'create', async (doc) => {
    if (firstAttempt) {
      firstAttempt = false;
      // Simulate another server inserting seq 2 just before us
      stored.push({ seq: 2, prev: 'h1', username: 'b', action: 'GET /risk', status: 200, at: 't2', hash: 'h2' });
      const dupErr = new Error('E11000 duplicate key');
      dupErr.code = 11000;
      throw dupErr;
    }
    stored.push(doc);
    return doc;
  });

  await record({ username: 'scanner1', action: 'POST /scan', status: 200 }, key);
  assert.strictEqual(stored[stored.length - 1].seq, 3);
  assert.strictEqual(stored[stored.length - 1].prev, 'h2');
});

test('detects tampered entry, deleted middle entry, wrong key, and seq gap', async (t) => {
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

  const tampered = stored.map((e) => ({ ...e }));
  tampered[1].status = 200;
  assert.strictEqual(verify(tampered, key), 1);

  const deletedMiddle = [stored[0], stored[2]];
  assert.strictEqual(verify(deletedMiddle, key), 1);

  assert.strictEqual(verify(stored, 'w'.repeat(32)), 0);
});

test('Merkle root anchor detects tail truncation cleanly', async (t) => {
  const stored = [];
  t.mock.method(Audit, 'findOne', () => ({
    sort: async () => (stored.length ? stored[stored.length - 1] : null),
  }));
  t.mock.method(Audit, 'create', async (doc) => {
    stored.push(doc);
    return doc;
  });

  await record({ username: 'scanner1', action: 'POST /login', status: 200 }, key);
  await record({ username: 'admin1', action: 'GET /risk', status: 200 }, key);
  await record({ username: 'admin1', action: 'GET /audit/proof', status: 200 }, key);

  const fullProof = buildAuditProof(stored, key);
  const truncatedProof = buildAuditProof(stored.slice(0, 2), key);

  assert.strictEqual(fullProof.chainIntact, true);
  assert.strictEqual(fullProof.headSeq, 3);
  assert.strictEqual(fullProof.merkleRoot.length, 64);
  // Even though truncated chain passes verify(), Merkle anchor exposes missing tail entry
  assert.strictEqual(truncatedProof.chainIntact, true);
  assert.notStrictEqual(fullProof.merkleRoot, truncatedProof.merkleRoot);
  assert.strictEqual(computeMerkleRoot([]).length, 64);
});
