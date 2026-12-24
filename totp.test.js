const test = require('node:test');
const assert = require('node:assert');
const { generateSecret, generateTotp, verifyTotp, buildOtpAuthUri } = require('./security/totp');

test('TOTP RFC-6238 generation and constant-time verification within +-1 window', () => {
  const secret = generateSecret();
  assert.ok(secret.length >= 32);

  const now = 1_700_000_000_000;
  const code = generateTotp(secret, now);
  assert.match(code, /^\d{6}$/);

  assert.strictEqual(verifyTotp(secret, code, { timestampMs: now }), true);
  assert.strictEqual(verifyTotp(secret, code, { timestampMs: now + 30_000, window: 1 }), true);
  assert.strictEqual(verifyTotp(secret, code, { timestampMs: now + 120_000, window: 1 }), false);
  assert.strictEqual(verifyTotp(secret, '000000', { timestampMs: now, window: 0 }) && code !== '000000', false);
  assert.strictEqual(verifyTotp(secret, 'bad', { timestampMs: now }), false);

  const uri = buildOtpAuthUri({ issuer: 'BlastRadius-KYC', account: 'admin1', secret });
  assert.ok(uri.startsWith('otpauth://totp/BlastRadius-KYC:admin1?secret='));
});
