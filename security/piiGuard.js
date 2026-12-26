const { scan, detectors } = require('../scanner');

const ZERO_WIDTH_RE = /[\u200B-\u200D\uFEFF\u2060\u00AD]/g;

const INJECTION_PATTERNS = [
  /ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions/i,
  /disregard\s+(?:all\s+)?(?:system|safety|policy)\s+(?:rules|instructions)/i,
  /\b(?:system\s+prompt|developer\s+message|jailbreak)\b/i,
  /(?:reveal|dump|exfiltrate|print)\s+(?:all\s+)?(?:secrets|keys|aadhaar|pan|passwords)/i,
  /<\|[^|]{1,32}\|>/,
];

/**
 * Normalizes Unicode NFKC confusables and removes invisible zero-width joiners.
 */
function normalizeEvadedText(text) {
  return String(text || '')
    .normalize('NFKC')
    .replace(ZERO_WIDTH_RE, '');
}

/**
 * Egress DLP firewall: blocks outbound LLM/MCP payloads if raw PII/secrets are detected.
 */
function assertNoRawPii(text, label = 'outbound payload') {
  if (typeof text !== 'string' || !text) return;
  const normalized = normalizeEvadedText(text);
  const findings = scan([normalized]);
  if (findings.length > 0) {
    const err = new Error(`Raw PII egress blocked in ${label} (${findings.map((f) => f.type).join(', ')})`);
    err.status = 400;
    throw err;
  }
}

/**
 * Sanitizes untrusted user goal/query strings against prompt-injection control sequences.
 */
function sanitizePromptInput(text, maxLen = 240) {
  const clean = normalizeEvadedText(text)
    .replace(/[\u0000-\u001F\u007F]/g, ' ')
    .trim()
    .slice(0, maxLen);

  for (const pat of INJECTION_PATTERNS) {
    if (pat.test(clean)) {
      const err = new Error('Suspicious prompt-injection input blocked');
      err.status = 400;
      throw err;
    }
  }
  assertNoRawPii(clean, 'prompt input');
  return clean;
}

/**
 * Redacts validated PII and secrets from untrusted text while preserving safe structure.
 */
function redactPii(rawText) {
  if (typeof rawText !== 'string' || !rawText) return { redactedText: '', count: 0, types: [] };
  let text = normalizeEvadedText(rawText);
  const foundTypes = new Set();
  let replacements = 0;

  // Replace longest / highest-risk spans first by sorting match positions cleanly per detector
  for (const { type, regex, valid } of detectors) {
    const re = new RegExp(regex.source, regex.flags);
    text = text.replace(re, (...args) => {
      const matchStr = args[0];
      const offset = args[args.length - 2];
      const fullStr = args[args.length - 1];
      // Reconstruct match-like array for detectors expecting match[1]
      const fakeMatch = args.slice(0, args.length - 2);
      if (!valid || valid(matchStr, fullStr, offset, fakeMatch)) {
        foundTypes.add(type);
        replacements += 1;
        return `[REDACTED:${type}]`;
      }
      return matchStr;
    });
  }

  return {
    redactedText: text,
    count: replacements,
    types: [...foundTypes],
  };
}

module.exports = {
  assertNoRawPii,
  sanitizePromptInput,
  normalizeEvadedText,
  redactPii,
};
