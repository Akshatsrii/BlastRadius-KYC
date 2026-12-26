const test = require('node:test');
const assert = require('node:assert');
const argon2 = require('argon2');
const createApp = require('./app');
const User = require('./models/User');
const Audit = require('./models/Audit');
const { generateTotp } = require('./security/totp');

const secret = 's'.repeat(32);
const auditKey = 'a'.repeat(32);

test('MFA setup, TOTP login enforcement, and 5-attempt account lockout (423)', async (t) => {
  const passwordHash = await argon2.hash('BankPass1234!');
  const userDoc = {
    username: 'bankadmin',
    role: 'admin',
    passwordHash,
    mfaEnabled: false,
    failedLogins: 0,
  };

  t.mock.method(User, 'findOne', async ({ username }) =>
    username === 'bankadmin' ? userDoc : null
  );
  t.mock.method(User, 'updateOne', async (_q, update) => {
    if (update.$unset?.lockedUntil) delete userDoc.lockedUntil;
    Object.assign(userDoc, { ...update });
    delete userDoc.$unset;
    return {};
  });
  t.mock.method(Audit, 'findOne', () => ({ sort: async () => null }));
  t.mock.method(Audit, 'create', async () => {});

  const server = createApp(secret, auditKey).listen(0);
  t.after(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}`;

  // 1. Initial login succeeds without MFA
  const login1 = await fetch(`${base}/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'bankadmin', password: 'BankPass1234!' }),
  });
  assert.strictEqual(login1.status, 200);
  const { token } = await login1.json();

  // 2. Setup & verify MFA
  const setupRes = await fetch(`${base}/mfa/setup`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}` },
  });
  assert.strictEqual(setupRes.status, 200);
  const { secret: mfaSecret } = await setupRes.json();
  assert.ok(userDoc.mfaSecretEnc.startsWith('v2:'));

  const badVerify = await fetch(`${base}/mfa/verify`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify({ otp: '000000' }),
  });
  if (generateTotp(mfaSecret) !== '000000') {
    assert.strictEqual(badVerify.status, 401);
  }

  const okVerify = await fetch(`${base}/mfa/verify`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify({ otp: generateTotp(mfaSecret) }),
  });
  assert.strictEqual(okVerify.status, 200);
  assert.strictEqual(userDoc.mfaEnabled, true);

  // 3. Login now requires TOTP
  const missingOtp = await fetch(`${base}/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'bankadmin', password: 'BankPass1234!' }),
  });
  assert.strictEqual(missingOtp.status, 401);
  assert.strictEqual((await missingOtp.json()).mfaRequired, true);

  const validMfaLogin = await fetch(`${base}/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'bankadmin', password: 'BankPass1234!', otp: generateTotp(mfaSecret) }),
  });
  assert.strictEqual(validMfaLogin.status, 200);

  // 4. 5 consecutive bad passwords lock account (423)
  for (let i = 0; i < 5; i += 1) {
    const r = await fetch(`${base}/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'bankadmin', password: 'WrongPassword!' }),
    });
    assert.strictEqual(r.status, 401);
  }

  const locked = await fetch(`${base}/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'bankadmin', password: 'BankPass1234!', otp: generateTotp(mfaSecret) }),
  });
  assert.strictEqual(locked.status, 423);

  // 5. Session inspection & Password rotation revokes active JWT immediately
  const sessionRes = await fetch(`${base}/session`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  assert.strictEqual(sessionRes.status, 200);
  const session = await sessionRes.json();
  assert.strictEqual(session.username, 'bankadmin');
  assert.strictEqual(session.mfaEnabled, true);

  const weakPw = await fetch(`${base}/password/change`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify({ currentPassword: 'BankPass1234!', newPassword: 'weak' }),
  });
  assert.strictEqual(weakPw.status, 400);

  const rotatedPw = await fetch(`${base}/password/change`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify({ currentPassword: 'BankPass1234!', newPassword: 'NewBankPass9876@' }),
  });
  assert.strictEqual(rotatedPw.status, 200);

  const postRotateSession = await fetch(`${base}/session`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  assert.strictEqual(postRotateSession.status, 401);
});
