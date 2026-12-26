const crypto = require('crypto');

const ALGO = 'aes-256-gcm';
const IV_BYTES = 12;
const KEY_VERSION_V1 = 'v1';
const KEY_VERSION_V2 = 'v2';
const HKDF_SALT = 'blastradius-kyc-vault-salt-v2';

function assertMasterSecret(masterSecret) {
  if (typeof masterSecret !== 'string' || masterSecret.length < 32) {
    throw new Error('VAULT_KEY kam se kam 32 characters ka hona chahiye');
  }
}

// Legacy v1 single SHA-256 KDF (retained only for decrypting legacy v1 ciphertexts)
function deriveLegacyKey(masterSecret) {
  assertMasterSecret(masterSecret);
  return crypto.createHash('sha256').update(masterSecret, 'utf8').digest();
}

// v2 HKDF-SHA256 domain-separated key derivation (distinct keys for encryption vs blind indexing)
function deriveDomainKey(masterSecret, domain) {
  assertMasterSecret(masterSecret);
  return Buffer.from(crypto.hkdfSync('sha256', masterSecret, HKDF_SALT, domain, 32));
}

function deriveKey(masterSecret) {
  return deriveDomainKey(masterSecret, 'blastradius:aes-gcm:v2');
}

/**
 * Encrypts plaintext using authenticated AES-256-GCM with HKDF domain key ("v2:ivHex:tagHex:cipherHex").
 */
function encryptField(plaintext, masterSecret) {
  const key = deriveDomainKey(masterSecret, 'blastradius:aes-gcm:v2');
  const iv = crypto.randomBytes(IV_BYTES);
  const cipher = crypto.createCipheriv(ALGO, key, iv);
  const encrypted = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${KEY_VERSION_V2}:${iv.toString('hex')}:${tag.toString('hex')}:${encrypted.toString('hex')}`;
}

/**
 * Decrypts v2 (HKDF) or legacy v1 AES-256-GCM payload and verifies auth tag integrity.
 */
function decryptField(payload, masterSecret) {
  if (typeof payload !== 'string') throw new Error('Invalid encrypted payload');
  const parts = payload.split(':');
  const version = parts[0];
  if (parts.length !== 4 || (version !== KEY_VERSION_V1 && version !== KEY_VERSION_V2)) {
    throw new Error('Unsupported vault payload format');
  }

  const [, ivHex, tagHex, dataHex] = parts;
  const key =
    version === KEY_VERSION_V2
      ? deriveDomainKey(masterSecret, 'blastradius:aes-gcm:v2')
      : deriveLegacyKey(masterSecret);
  const decipher = crypto.createDecipheriv(ALGO, key, Buffer.from(ivHex, 'hex'));
  decipher.setAuthTag(Buffer.from(tagHex, 'hex'));

  const decrypted = Buffer.concat([
    decipher.update(Buffer.from(dataHex, 'hex')),
    decipher.final(),
  ]);
  return decrypted.toString('utf8');
}

/**
 * Re-encrypts legacy v1 or rotated-key ciphertext to fresh v2 ciphertext.
 */
function rotateCiphertext(payload, oldMasterSecret, newMasterSecret = oldMasterSecret) {
  const plaintext = decryptField(payload, oldMasterSecret);
  return encryptField(plaintext, newMasterSecret);
}

/**
 * Produces a deterministic domain-separated HMAC-SHA256 blind index without storing plaintext.
 */
function blindIndex(type, value, masterSecret) {
  const key = deriveDomainKey(masterSecret, 'blastradius:blind-index:v2');
  return crypto
    .createHmac('sha256', key)
    .update(`${type}:${String(value).trim()}`)
    .digest('hex');
}

module.exports = {
  encryptField,
  decryptField,
  blindIndex,
  rotateCiphertext,
  deriveKey,
  deriveDomainKey,
  deriveLegacyKey,
};
