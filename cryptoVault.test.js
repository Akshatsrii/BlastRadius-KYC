const test = require('node:test');
const assert = require('node:assert');
const {
  encryptField,
  decryptField,
  blindIndex,
  rotateCiphertext,
  deriveDomainKey,
} = require('./security/cryptoVault');

const masterKey = 'vault-master-secret-key-at-least-32-chars';

test('AES-256-GCM encryptField and decryptField roundtrip with unique IVs', () => {
  const c1 = encryptField('ABCDE1234F', masterKey);
  const c2 = encryptField('ABCDE1234F', masterKey);

  assert.ok(c1.startsWith('v2:'));
  assert.notStrictEqual(c1, c2); // unique random IV per encryption
  assert.ok(!c1.includes('ABCDE1234F'));
  assert.strictEqual(decryptField(c1, masterKey), 'ABCDE1234F');
  assert.strictEqual(decryptField(c2, masterKey), 'ABCDE1234F');
});

test('HKDF domain separation and key rotation work cleanly', () => {
  const aesKey = deriveDomainKey(masterKey, 'blastradius:aes-gcm:v2');
  const idxKey = deriveDomainKey(masterKey, 'blastradius:blind-index:v2');
  assert.notStrictEqual(aesKey.toString('hex'), idxKey.toString('hex'));

  const newKey = 'rotated-vault-master-secret-key-32-chars!!';
  const oldCipher = encryptField('SECRET-TOKEN-99', masterKey);
  const rotated = rotateCiphertext(oldCipher, masterKey, newKey);
  assert.ok(rotated.startsWith('v2:'));
  assert.strictEqual(decryptField(rotated, newKey), 'SECRET-TOKEN-99');
  assert.throws(() => decryptField(rotated, masterKey));
});

test('AES-256-GCM fails closed on ciphertext tampering or wrong key', () => {
  const enc = encryptField('298765432101', masterKey);
  const parts = enc.split(':');
  // Flip one hex char in ciphertext
  const flipped = parts[3].slice(0, -1) + (parts[3].endsWith('0') ? '1' : '0');
  const tampered = [parts[0], parts[1], parts[2], flipped].join(':');

  assert.throws(() => decryptField(tampered, masterKey));
  assert.throws(() => decryptField(enc, 'wrong-key-that-is-also-32-characters-long'));
});

test('blindIndex is deterministic per key+type and never leaks plaintext', () => {
  const h1 = blindIndex('PAN', 'ABCDE1234F', masterKey);
  const h2 = blindIndex('PAN', 'ABCDE1234F', masterKey);
  const h3 = blindIndex('AADHAAR', 'ABCDE1234F', masterKey);

  assert.strictEqual(h1, h2);
  assert.notStrictEqual(h1, h3);
  assert.strictEqual(h1.length, 64);
});
