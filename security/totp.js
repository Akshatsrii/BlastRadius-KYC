const crypto = require('crypto');

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function base32Encode(buf) {
  let bits = 0;
  let value = 0;
  let output = '';
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

function base32Decode(str) {
  const clean = String(str || '').toUpperCase().replace(/=+$/, '').replace(/\s+/g, '');
  let bits = 0;
  let value = 0;
  const bytes = [];
  for (const ch of clean) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) throw new Error('Invalid Base32 character');
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

function generateSecret(byteLength = 20) {
  return base32Encode(crypto.randomBytes(byteLength));
}

function generateTotp(secretBase32, timestampMs = Date.now(), stepSec = 30) {
  const key = base32Decode(secretBase32);
  const counter = BigInt(Math.floor(timestampMs / 1000 / stepSec));
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(counter, 0);

  const hmac = crypto.createHmac('sha1', key).update(msg).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code =
    (((hmac[offset] & 0x7f) << 24) |
      ((hmac[offset + 1] & 0xff) << 16) |
      ((hmac[offset + 2] & 0xff) << 8) |
      (hmac[offset + 3] & 0xff)) %
    1_000_000;

  return String(code).padStart(6, '0');
}

function verifyTotp(secretBase32, code, { window = 1, timestampMs = Date.now(), stepSec = 30 } = {}) {
  const candidate = String(code || '').trim();
  if (!/^\d{6}$/.test(candidate)) return false;

  const candBuf = Buffer.from(candidate, 'utf8');
  for (let offset = -window; offset <= window; offset += 1) {
    const expected = generateTotp(secretBase32, timestampMs + offset * stepSec * 1000, stepSec);
    if (crypto.timingSafeEqual(candBuf, Buffer.from(expected, 'utf8'))) {
      return true;
    }
  }
  return false;
}

function buildOtpAuthUri({ issuer = 'BlastRadius-KYC', account, secret }) {
  return `otpauth://totp/${encodeURIComponent(issuer)}:${encodeURIComponent(account)}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;
}

module.exports = { generateSecret, generateTotp, verifyTotp, buildOtpAuthUri, base32Encode, base32Decode };
