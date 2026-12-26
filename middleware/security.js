const crypto = require('crypto');
const { rateLimit } = require('express-rate-limit');

const DANGEROUS_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function hasPrototypePollutionKey(obj, depth = 0) {
  if (!obj || typeof obj !== 'object' || depth > 8) return false;
  if (Array.isArray(obj)) {
    return obj.some((item) => hasPrototypePollutionKey(item, depth + 1));
  }
  for (const key of Object.keys(obj)) {
    if (DANGEROUS_KEYS.has(key)) return true;
    if (hasPrototypePollutionKey(obj[key], depth + 1)) return true;
  }
  return false;
}

/**
 * Enforces JSON Content-Type (415) on non-empty mutating requests and blocks prototype pollution keys (400).
 */
function guardJsonAndPrototype() {
  return (req, res, next) => {
    const hasBody =
      Number(req.headers['content-length'] || 0) > 0 || Boolean(req.headers['transfer-encoding']);
    if (hasBody && ['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) {
      const ct = String(req.headers['content-type'] || '').toLowerCase();
      if (!ct.includes('application/json')) {
        return res.status(415).json({ error: 'Content-Type application/json required' });
      }
    }
    if (hasPrototypePollutionKey(req.body)) {
      return res.status(400).json({ error: 'Dangerous prototype key blocked' });
    }
    return next();
  };
}

/**
 * Attaches correlation ID, banking-grade HTTP security headers (HSTS, CSP, COOP, CORP, nosniff, DENY),
 * and records route timing metrics.
 */
function securityAndTelemetry(metrics) {
  return (req, res, next) => {
    const start = process.hrtime.bigint();
    const requestId = req.headers['x-request-id'] || crypto.randomUUID();
    req.requestId = requestId;

    res.setHeader('X-Request-Id', requestId);
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
    res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
    res.setHeader('X-Permitted-Cross-Domain-Policies', 'none');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
    res.setHeader('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'");

    res.on('finish', () => {
      const durationMs = Number(process.hrtime.bigint() - start) / 1e6;
      const routeKey = `${req.method} ${req.route?.path || req.path}`;
      metrics.record(routeKey, res.statusCode, durationMs);
    });

    next();
  };
}

function createExpensiveLimiter() {
  return rateLimit({
    windowMs: 60 * 1000,
    limit: 30,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Too many heavy AI/OCR requests, thodi der baad try karo' },
  });
}

function createScanLimiter() {
  return rateLimit({
    windowMs: 60 * 1000,
    limit: 120,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Scan rate limit exceeded' },
  });
}

module.exports = {
  securityAndTelemetry,
  guardJsonAndPrototype,
  createExpensiveLimiter,
  createScanLimiter,
};
