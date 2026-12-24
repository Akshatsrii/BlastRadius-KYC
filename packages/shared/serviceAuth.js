const crypto = require('crypto');

function sha256Hex(raw) {
  return crypto.createHash('sha256').update(String(raw || ''), 'utf8').digest('hex');
}

function buildCanonicalString({ method, path, timestamp, bodyString }) {
  return `${String(method).toUpperCase()}:${path}:${timestamp}:${sha256Hex(bodyString)}`;
}

/**
 * Signs an internal microservice-to-microservice HTTP request with HMAC-SHA256.
 */
function signServiceRequest({ serviceId, secret, method, path, bodyString = '', timestamp = Date.now() }) {
  if (!secret || secret.length < 32) {
    throw new Error('SERVICE_HMAC_SECRET kam se kam 32 characters');
  }
  const ts = String(timestamp);
  const canonical = buildCanonicalString({ method, path, timestamp: ts, bodyString });
  const sig = crypto.createHmac('sha256', secret).update(canonical).digest('hex');

  return {
    'x-service-id': serviceId,
    'x-service-timestamp': ts,
    'x-service-signature': sig,
  };
}

/**
 * Express middleware verifying zero-trust HMAC headers and +-30s replay window.
 */
function verifyServiceAuth(secret, { maxSkewMs = 30_000 } = {}) {
  if (!secret || secret.length < 32) {
    throw new Error('SERVICE_HMAC_SECRET kam se kam 32 characters');
  }

  return (req, res, next) => {
    const serviceId = req.headers['x-service-id'];
    const ts = req.headers['x-service-timestamp'];
    const sig = req.headers['x-service-signature'];

    if (typeof serviceId !== 'string' || typeof ts !== 'string' || typeof sig !== 'string') {
      return res.status(401).json({ error: 'Missing internal service auth headers' });
    }

    const numTs = Number(ts);
    if (!Number.isFinite(numTs) || Math.abs(Date.now() - numTs) > maxSkewMs) {
      return res.status(401).json({ error: 'Stale or invalid service timestamp' });
    }

    const bodyString =
      typeof req.rawBody === 'string'
        ? req.rawBody
        : req.body && Object.keys(req.body).length > 0
          ? JSON.stringify(req.body)
          : '';

    const canonical = buildCanonicalString({
      method: req.method,
      path: req.originalUrl,
      timestamp: ts,
      bodyString,
    });
    const expected = crypto.createHmac('sha256', secret).update(canonical).digest('hex');

    const sigBuf = Buffer.from(sig, 'hex');
    const expBuf = Buffer.from(expected, 'hex');
    if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
      return res.status(403).json({ error: 'Invalid service signature' });
    }

    req.callerService = serviceId;
    return next();
  };
}

module.exports = { signServiceRequest, verifyServiceAuth, sha256Hex };
