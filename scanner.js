/**
 * BlastRadius PII & Secret Scanner (v0.2)
 * Scans raw text items (e.g., email bodies) and returns deduplicated, masked findings only.
 * Raw sensitive values are never returned or persisted.
 */

const crypto = require('node:crypto');

const NON_AADHAAR_PREFIX = /\b(?:order|invoice|inv|txn|transaction|ref|reference|tracking|awb|ticket|id)\s*(?:#|no\.?|number|id)?\s*[:=\-]?\s*$/i;
const AADHAAR_CONTEXT = /\b(?:aadhaar|aadhar|uidai|uid|kyc)\b/i;

// Verhoeff checksum tables for validating unformatted 12-digit Aadhaar numbers
const V_D = [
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
const V_P = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
  [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
  [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
  [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
  [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
  [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
  [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];

function isValidVerhoeff(numStr) {
  let c = 0;
  const digits = numStr.split('').reverse();
  for (let i = 0; i < digits.length; i += 1) {
    c = V_D[c][V_P[i % 8][Number(digits[i])]];
  }
  return c === 0;
}

function isLikelyAadhaar(raw, text, index) {
  const before = text.slice(Math.max(0, index - 32), index);
  if (NON_AADHAAR_PREFIX.test(before) && !AADHAAR_CONTEXT.test(before)) {
    return false;
  }

  const hasSeparator = /[\s-]/.test(raw);
  if (hasSeparator || AADHAAR_CONTEXT.test(before)) {
    return true;
  }

  // Unformatted 12-digit number without Aadhaar context: require valid Aadhaar prefix & Verhoeff checksum
  return /^[2-9]\d{11}$/.test(raw) && isValidVerhoeff(raw);
}

const DETECTORS = [
  {
    type: 'AADHAAR',
    weight: 8,
    regex: /(?<!\d)\d{4}[\s-]?\d{4}[\s-]?\d{4}(?!\d)/g,
    validate: isLikelyAadhaar,
    normalize: (val) => val.replace(/\D/g, ''),
    mask: (val) => {
      const digits = val.replace(/\D/g, '');
      return `XXXX-XXXX-${digits.slice(-4)}`;
    },
  },
  {
    type: 'PAN',
    weight: 7,
    regex: /\b[A-Z]{5}[0-9]{4}[A-Z]\b/g,
    normalize: (val) => val.toUpperCase(),
    mask: (val) => `XXXXX${val.slice(5, 9)}X`,
  },
  {
    type: 'PHONE',
    weight: 4,
    regex: /(?<!\d)(?:\+91[\s-]?)?[6-9]\d{9}(?!\d)/g,
    normalize: (val) => val.replace(/\D/g, '').slice(-10),
    mask: (val) => {
      const digits = val.replace(/\D/g, '');
      return `XXXXXX${digits.slice(-4)}`;
    },
  },
  {
    type: 'IFSC',
    weight: 3,
    regex: /\b[A-Z]{4}0[A-Z0-9]{6}\b/g,
    normalize: (val) => val.toUpperCase(),
    mask: (val) => `${val.slice(0, 4)}0XXXXXX`,
  },
  {
    type: 'PASSWORD',
    weight: 9,
    regex: /\b(?:password|passwd|pwd|pass)(?:\s*[:=]\s*|\s+-\s*|-\s+)(\S+)/gi,
    normalize: (val, match) => match[1],
    mask: () => '********',
  },
];

function hashFinding(type, normalizedValue) {
  return crypto.createHash('sha256').update(`${type}:${normalizedValue}`).digest('hex');
}

/**
 * Scan an array of text strings and return deduplicated, masked findings with risk weights.
 * @param {string[]} mails
 * @returns {Array<{ type: string, weight: number, masked: string, mailIndex: number }>}
 */
function scan(mails) {
  if (!Array.isArray(mails)) return [];

  const findings = [];
  const seen = new Set();

  mails.forEach((text, mailIndex) => {
    if (typeof text !== 'string') return;

    for (const detector of DETECTORS) {
      const regex = new RegExp(detector.regex.source, detector.regex.flags);
      let match;

      while ((match = regex.exec(text)) !== null) {
        if (detector.validate && !detector.validate(match[0], text, match.index)) {
          continue;
        }

        const normalized = detector.normalize ? detector.normalize(match[0], match) : match[0];
        const key = hashFinding(detector.type, normalized);
        if (seen.has(key)) {
          continue;
        }
        seen.add(key);

        findings.push({
          type: detector.type,
          weight: detector.weight,
          masked: detector.mask(match[0]),
          mailIndex,
        });
      }
    }
  });

  return findings;
}

module.exports = { scan };
