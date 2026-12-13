/**
 * BlastRadius PII & Secret Scanner (v0.1)
 * Scans raw text items (e.g., email bodies) and returns masked findings only.
 * Raw sensitive values are never returned or persisted.
 */

const DETECTORS = [
  {
    type: 'AADHAAR',
    weight: 8,
    regex: /(?<!\d)\d{4}[\s-]?\d{4}[\s-]?\d{4}(?!\d)/g,
    mask: (val) => {
      const digits = val.replace(/\D/g, '');
      return `XXXX-XXXX-${digits.slice(-4)}`;
    },
  },
  {
    type: 'PAN',
    weight: 7,
    regex: /\b[A-Z]{5}[0-9]{4}[A-Z]\b/g,
    mask: (val) => `XXXXX${val.slice(5, 9)}X`,
  },
  {
    type: 'PHONE',
    weight: 4,
    regex: /(?<!\d)(?:\+91[\s-]?)?[6-9]\d{9}(?!\d)/g,
    mask: (val) => {
      const digits = val.replace(/\D/g, '');
      return `XXXXXX${digits.slice(-4)}`;
    },
  },
  {
    type: 'IFSC',
    weight: 3,
    regex: /\b[A-Z]{4}0[A-Z0-9]{6}\b/g,
    mask: (val) => `${val.slice(0, 4)}0XXXXXX`,
  },
  {
    type: 'PASSWORD',
    weight: 9,
    regex: /\b(?:password|passwd|pwd)\s*[:=]\s*(\S+)/gi,
    mask: () => '********',
  },
];

/**
 * Scan an array of text strings and return masked findings with risk weights.
 * @param {string[]} mails
 * @returns {Array<{ type: string, weight: number, masked: string, mailIndex: number }>}
 */
function scan(mails) {
  if (!Array.isArray(mails)) return [];

  const findings = [];

  mails.forEach((text, mailIndex) => {
    if (typeof text !== 'string') return;

    for (const detector of DETECTORS) {
      const regex = new RegExp(detector.regex.source, detector.regex.flags);
      let match;

      while ((match = regex.exec(text)) !== null) {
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
