const crypto = require('crypto');
const { rateLimit } = require('express-rate-limit');

/**
 * Attaches correlation ID, strict API security headers (CSP, nosniff, DENY),
 * and records route timing metrics.
 */
function securityAndTelemetry(metrics) {
  return (req, res, next) => {
    const start = process.hrtime.bigint();
    const requestId = req.headers['x-request-id'] || crypto.randomUUID();
    req.requestId = requestId;

    res.setHeader('X-Request-Id', requestId);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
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

module.exports = { securityAndTelemetry, createExpensiveLimiter, createScanLimiter };
