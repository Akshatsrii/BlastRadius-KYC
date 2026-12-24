const crypto = require('crypto');

const ALGO = 'aes-256-gcm';
const IV_BYTES = 12;
const KEY_VERSION = 'v1';

function deriveKey(masterSecret) {
  if (typeof masterSecret !== 'string' || masterSecret.length < 32) {
    throw new Error('VAULT_KEY kam se kam 32 characters ka hona chahiye');
  }
  return crypto.createHash('sha256').update(masterSecret, 'utf8').digest();
}

/**
 * Encrypts plaintext using authenticated AES-256-GCM ("v1:ivHex:tagHex:cipherHex").
 */
function encryptField(plaintext, masterSecret) {
  const key = deriveKey(masterSecret);
  const iv = crypto.randomBytes(IV_BYTES);
  const cipher = crypto.createCipheriv(ALGO, key, iv);
  const encrypted = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${KEY_VERSION}:${iv.toString('hex')}:${tag.toString('hex')}:${encrypted.toString('hex')}`;
}

/**
 * Decrypts AES-256-GCM payload and verifies authentication tag integrity.
 */
function decryptField(payload, masterSecret) {
  if (typeof payload !== 'string') throw new Error('Invalid encrypted payload');
  const parts = payload.split(':');
  if (parts.length !== 4 || parts[0] !== KEY_VERSION) {
    throw new Error('Unsupported vault payload format');
  }

  const [, ivHex, tagHex, dataHex] = parts;
  const key = deriveKey(masterSecret);
  const decipher = crypto.createDecipheriv(ALGO, key, Buffer.from(ivHex, 'hex'));
  decipher.setAuthTag(Buffer.from(tagHex, 'hex'));

  const decrypted = Buffer.concat([
    decipher.update(Buffer.from(dataHex, 'hex')),
    decipher.final(),
  ]);
  return decrypted.toString('utf8');
}

/**
 * Produces a deterministic keyed HMAC-SHA256 blind index for deduplication without storing plaintext.
 */
function blindIndex(type, value, masterSecret) {
  const key = deriveKey(masterSecret);
  return crypto
    .createHmac('sha256', key)
    .update(`${type}:${String(value).trim()}`)
    .digest('hex');
}

module.exports = { encryptField, decryptField, blindIndex, deriveKey };
