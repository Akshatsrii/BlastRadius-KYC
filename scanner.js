// Use synthetic / dummy data only. Never scan or store real leaked PII.
// Aadhaar checksum (Verhoeff algorithm)
const d = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
  [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
  [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
  [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
  [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
  [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
  [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
  [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
  [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];
const p = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
  [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
  [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
  [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
  [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
  [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
  [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];

const validAadhaar = (n) =>
  [...n].reverse().reduce((c, x, i) => d[c][p[i % 8][+x]], 0) === 0;

const NON_AADHAAR_PREFIX = /\b(?:order|invoice|inv|txn|transaction|ref|reference|tracking|awb|ticket|id)(?:\s+(?:no\.?|number|id))?\s*(?:#|:|=|-)?\s*$/i;
const AADHAAR_CONTEXT = /\b(?:aadhaar|aadhar|uidai|uid)\b/i;

const NON_SECRET_WORDS = new Set([
  'reset',
  'link',
  'policy',
  'expired',
  'changed',
  'updated',
  'sent',
  'required',
  'forgot',
  'help',
  'recovery',
  'nahi',
  'bhej',
  'diya',
  'karo',
]);

function isLikelyPassword(match) {
  const separator = match[1];
  const token = match[2];
  if (!token || NON_SECRET_WORDS.has(token.toLowerCase())) return false;

  // For prose connectors (-, hai, is), require at least one digit or symbol in the token
  if (!/[:=]/.test(separator)) {
    return /[\d!@#$%^&*_+\-=?.]/.test(token);
  }
  return true;
}

const detectors = [
  {
    type: 'AADHAAR',
    weight: 10,
    regex: /\b[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}\b/g,
    valid: (value, text, index) => {
      const before = text.slice(Math.max(0, index - 32), index);
      if (NON_AADHAAR_PREFIX.test(before) && !AADHAAR_CONTEXT.test(before)) {
        return false;
      }
      return validAadhaar(value.replace(/[\s-]/g, ''));
    },
    normalize: (value) => value.replace(/[\s-]/g, ''),
  },
  {
    type: 'PAN',
    weight: 7,
    regex: /\b[A-Z]{5}\d{4}[A-Z]\b/gi,
    normalize: (value) => value.toUpperCase(),
  },
  {
    type: 'PASSWORD',
    weight: 15,
    regex: /\b(?:password|passwd|pwd|pass)(\s*[:=]\s*|\s+-\s*|-\s+|\s+(?:hai|is)\s+)(\S+)/gi,
    valid: (_value, _text, _index, match) => isLikelyPassword(match),
    normalize: (_value, match) => match[2],
  },
];

function scan(mails) {
  if (!Array.isArray(mails)) return [];

  const found = new Map(); // count each unique finding once
  for (const text of mails) {
    if (typeof text !== 'string') continue;
    for (const { type, weight, regex, valid, normalize } of detectors) {
      for (const match of text.matchAll(regex)) {
        const value = match[0];
        if (!valid || valid(value, text, match.index, match)) {
          const key = normalize ? normalize(value, match) : value;
          found.set(`${type}:${key}`, { type, weight });
        }
      }
    }
  }
  return [...found.values()];
}

module.exports = { scan };
