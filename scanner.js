// Use synthetic / dummy data only. Never scan or store real leaked PII.
const { shannonEntropy } = require('./entropy');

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

// Payment card checksum (Luhn algorithm)
function validLuhn(digits) {
  if (digits.length < 13 || digits.length > 19 || /^(\d)\1+$/.test(digits)) return false;
  let sum = 0;
  let dbl = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let n = Number(digits[i]);
    if (dbl) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    dbl = !dbl;
  }
  return sum % 10 === 0;
}

const NON_ID_PREFIX = /\b(?:order|invoice|inv|txn|transaction|ref|reference|tracking|awb|ticket|id)(?:\s+(?:no\.?|number|id))?\s*(?:#|:|=|-)?\s*$/i;
const AADHAAR_CONTEXT = /\b(?:aadhaar|aadhar|uidai|uid)\b/i;
const BANK_ACCOUNT_CONTEXT = /\b(?:a\/c|acct|account)\s*(?:(?:no\.?|number)\s*)?(?:#|:|=|-)?\s*$/i;

const detectors = [
  {
    type: 'AADHAAR',
    weight: 10,
    regex: /\b[2-9]\d{3}[\s.-]?\d{4}[\s.-]?\d{4}\b/g,
    valid: (value, text, index) => {
      const before = text.slice(Math.max(0, index - 32), index);
      if (NON_ID_PREFIX.test(before) && !AADHAAR_CONTEXT.test(before)) {
        return false;
      }
      return validAadhaar(value.replace(/[\s.-]/g, ''));
    },
  },
  {
    type: 'PAN',
    weight: 7,
    regex: /\b[A-Z]{5}[\s-]?\d{4}[\s-]?[A-Z]\b/gi,
    // Reject TitleCase prose like "March 2026 A" or "Order-2026-A" when separators are present
    valid: (value) =>
      !/[\s-]/.test(value) || /^[A-Z\d\s-]+$/.test(value) || /^[a-z\d\s-]+$/.test(value),
  },
  {
    type: 'CARD',
    weight: 12,
    regex: /\b(?:\d{4}[\s-]?){3}\d{1,7}\b/g,
    valid: (value, text, index) => {
      const before = text.slice(Math.max(0, index - 32), index);
      if (NON_ID_PREFIX.test(before)) return false;
      return validLuhn(value.replace(/[\s-]/g, ''));
    },
  },
  {
    type: 'PHONE',
    weight: 5,
    regex: /(?<!\d)(?:\+91[\s-]?)?[6-9]\d{9}(?!\d)/g,
    valid: (_value, text, index) => {
      const before = text.slice(Math.max(0, index - 32), index);
      return !NON_ID_PREFIX.test(before);
    },
  },
  {
    type: 'IFSC',
    weight: 4,
    regex: /\b[A-Z]{4}0[A-Z0-9]{6}\b/g,
  },
  {
    type: 'BANK_ACCOUNT',
    weight: 6,
    regex: /\b\d{9,18}\b/g,
    valid: (value, text, index) => {
      const before = text.slice(Math.max(0, index - 32), index);
      if (NON_ID_PREFIX.test(before) || AADHAAR_CONTEXT.test(before)) return false;
      return BANK_ACCOUNT_CONTEXT.test(before) && !/^(\d)\1+$/.test(value);
    },
  },
  {
    type: 'UPI_ID',
    weight: 5,
    // Restrict strictly to major Indian UPI PSP handles so corporate email addresses are never flagged
    regex: /\b[a-zA-Z0-9._-]{3,32}@(?:ok(?:sbi|axis|icici|hdfcbank)|ybl|ibl|axl|paytm|upi|apl|pingpay|icici|sbi|hdfcbank|kotak)\b/gi,
  },
  {
    type: 'PASSPORT',
    weight: 9,
    // Context-guarded Indian Passport format (1 uppercase letter + 7 digits) to eliminate false positives
    regex: /\b[A-PR-WYa-pr-wy][1-9]\d{6}\b/g,
    valid: (_value, text, index) => {
      const before = text.slice(Math.max(0, index - 32), index);
      return /\bpassport\b/i.test(before);
    },
  },
  {
    type: 'PASSWORD',
    weight: 15,
    // Require explicit connector after "pass" to avoid false positives like "boarding pass 4B" / "bus pass 2026"
    regex: /\b(?:(?:password|passwd|pwd)(?:\s*[:=]\s*|\s+-\s*|-\s+|\s+(?:(?:is|hai)\s+)?)|pass(?:\s*[:=]\s*|\s+-\s*|-\s+|\s+(?:is|hai)\s+))(?=\S*[\d@#$!])\S{4,}/gi,
  },
  {
    type: 'API_SECRET',
    weight: 12,
    // Detects prefixed keys (sk-..., ghp_..., AKIA...) or high-entropy secret assignments
    regex: /\b(?:sk-[a-zA-Z0-9_-]{16,}|ghp_[a-zA-Z0-9]{20,}|AKIA[0-9A-Z]{16}|(?:api[_-]?key|secret[_-]?key|token)\s*[:=]\s*([A-Za-z0-9_./+=-]{16,}))\b/g,
    valid: (value, _text, _index, match) => {
      const candidate = match?.[1] || value;
      return shannonEntropy(candidate) >= 3.2;
    },
  },
];

function scan(mails) {
  if (!Array.isArray(mails)) return [];

  const found = new Map(); // count each unique finding once
  mails.forEach((rawText, mailIndex) => {
    if (typeof rawText !== 'string') return;
    const text = rawText.length > 100_000 ? rawText.slice(0, 100_000) : rawText;
    for (const { type, weight, regex, valid } of detectors) {
      regex.lastIndex = 0;
      for (const match of text.matchAll(regex)) {
        const value = match[0];
        if (!valid || valid(value, text, match.index, match)) {
          const normalized =
            type === 'PHONE'
              ? value.replace(/\D/g, '').slice(-10)
              : value.replace(/[\s.-]/g, '').toUpperCase();
          const key = `${type}:${normalized}`;
          if (!found.has(key)) {
            const line = text.slice(0, match.index).split('\n').length;
            const severity = weight >= 10 ? 'critical' : weight >= 7 ? 'high' : 'medium';
            found.set(key, { type, weight, severity, mailIndex, line });
          }
        }
      }
    }
  });
  return [...found.values()];
}

module.exports = { scan, validLuhn, validAadhaar, detectors };
