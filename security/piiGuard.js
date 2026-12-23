const { scan } = require('../scanner');

const INJECTION_PATTERNS = [
  /ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions/i,
  /\b(?:system\s+prompt|developer\s+message|jailbreak)\b/i,
  /<\|[^|]{1,32}\|>/,
];

/**
 * Egress DLP firewall: blocks outbound LLM/MCP payloads if raw PII/secrets are detected.
 */
function assertNoRawPii(text, label = 'outbound payload') {
  if (typeof text !== 'string' || !text) return;
  const findings = scan([text]);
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
  const clean = String(text || '')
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

module.exports = { assertNoRawPii, sanitizePromptInput };
