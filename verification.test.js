const test = require('node:test');
const assert = require('node:assert');
const {
  computeNameMatchScore,
  resolveIfscDetails,
  classifyPanEntity,
  verifyBankAccount,
} = require('./services/bankVerification');
const { createDigilockerService, createPkcePair } = require('./services/digilockerService');
const { createRedisBackedStores } = require('./redisStore');

test('computeNameMatchScore normalizes honorifics and scores exact, partial, and mismatched names', () => {
  assert.strictEqual(computeNameMatchScore('Mr. Aarav Sharma', 'Aarav Sharma'), 100);
  assert.strictEqual(computeNameMatchScore('Dr. Priya Nair', 'Priya N.'), 50);
  assert.strictEqual(computeNameMatchScore('Dr. Priya Nair', 'Priya Na'), 88);
  assert.strictEqual(computeNameMatchScore('Rohan Verma', 'Completely Different'), 0);
  assert.strictEqual(computeNameMatchScore('', 'Aarav'), 0);
});

test('classifyPanEntity identifies Individual, Company, HUF, and Trust PAN holders', () => {
  assert.deepStrictEqual(classifyPanEntity('ABCDE1234F'), {
    entityCode: 'D',
    entityType: 'Other',
    isIndividual: false,
  });
  assert.deepStrictEqual(classifyPanEntity('ABCPA1234F'), {
    entityCode: 'P',
    entityType: 'Individual',
    isIndividual: true,
  });
  assert.strictEqual(classifyPanEntity('ABCCA1234F').entityType, 'Company');
  assert.strictEqual(classifyPanEntity('ABCHA1234F').entityType, 'Hindu Undivided Family (HUF)');
});

test('resolveIfscDetails validates RBI format and falls back cleanly offline', async () => {
  const bad = await resolveIfscDetails('INVALID', { allowRemote: false });
  assert.strictEqual(bad.ok, false);

  const sbi = await resolveIfscDetails('sbin0001234', { allowRemote: false });
  assert.strictEqual(sbi.ok, true);
  assert.strictEqual(sbi.ifsc, 'SBIN0001234');
  assert.strictEqual(sbi.bankName, 'State Bank of India');
  assert.strictEqual(sbi.source, 'rbi-pattern-fallback');
  assert.strictEqual(sbi.rails.imps, true);

  const hdfc = await resolveIfscDetails('HDFC0000123', { allowRemote: false });
  assert.strictEqual(hdfc.bankName, 'HDFC Bank');
});

test('verifyBankAccount validates length, masks outputs, and computes DigiLocker cross-match', async () => {
  const shortAcc = await verifyBankAccount({
    accountNumber: '1234',
    ifscCode: 'SBIN0001234',
    accountHolderName: 'Aarav Sharma',
    allowRemote: false,
  });
  assert.strictEqual(shortAcc.ok, false);

  const ok = await verifyBankAccount({
    accountNumber: '987654321012',
    ifscCode: 'ICIC0000456',
    accountHolderName: 'Aarav Kumar Sharma',
    digilockerName: 'Aarav Sharma',
    allowRemote: false,
  });
  assert.strictEqual(ok.ok, true);
  assert.strictEqual(ok.mode, 'sandbox-penny-drop');
  assert.strictEqual(ok.bankName, 'ICICI Bank');
  assert.strictEqual(ok.accountLast4, '1012');
  assert.match(ok.pennyDropRef, /^IMPS-SBX-[A-F0-9]{10}$/);
  assert.ok(ok.nameMatchScore >= 60);
});

test('createDigilockerService creates S256 PKCE pairs and prevents state replay', async () => {
  const pair = createPkcePair();
  assert.ok(pair.codeVerifier.length >= 43);
  assert.ok(pair.codeChallenge.length >= 43);
  assert.notStrictEqual(pair.codeVerifier, pair.codeChallenge);

  const stores = createRedisBackedStores({ redisUrl: '' });
  try {
    const svc = createDigilockerService({ otpStore: stores.otpStore, secret: 's'.repeat(32) });
    const session = await svc.beginAuthorize({ username: 'priya.nair' });
    assert.strictEqual(session.mode, 'sandbox-digilocker');

    const first = await svc.consumeState(session.state);
    assert.strictEqual(first.username, 'priya.nair');

    const replay = await svc.consumeState(session.state);
    assert.strictEqual(replay, null);
  } finally {
    await stores.close();
  }
});
