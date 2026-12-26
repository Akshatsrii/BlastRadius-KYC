const express = require('express');
const { redactPii } = require('../security/piiGuard');

const MAX_MAILS = 500;
const MAX_MAIL_CHARS = 50_000;

function isSupportedImageMagic(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 8) return false;
  const isPng = buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47;
  const isJpeg = buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff;
  const isWebp =
    buf.length >= 12 &&
    buf.subarray(0, 4).toString('ascii') === 'RIFF' &&
    buf.subarray(8, 12).toString('ascii') === 'WEBP';
  return isPng || isJpeg || isWebp;
}

function validateScanBody(body) {
  const { employeeId, mails } = body || {};
  if (
    typeof employeeId !== 'string' ||
    !employeeId.trim() ||
    employeeId.trim().length > 80 ||
    !Array.isArray(mails) ||
    !mails.every((m) => typeof m === 'string')
  ) {
    return 'employeeId aur mails chahiye';
  }
  if (mails.length > MAX_MAILS) {
    return `mails limit exceeded (max ${MAX_MAILS})`;
  }
  if (mails.some((m) => m.length > MAX_MAIL_CHARS)) {
    return `single mail length exceeded (max ${MAX_MAIL_CHARS} chars)`;
  }
  return null;
}

function createScanRouter({ allow, scan, scanImage, scanQueue, scanService, scanLimiter, expensiveLimiter }) {
  const router = express.Router();
  const applyScanLimit = scanLimiter ? [scanLimiter] : [];
  const applyExpensiveLimit = expensiveLimiter ? [expensiveLimiter] : [];

  router.post('/scan', allow('scanner'), ...applyScanLimit, async (req, res) => {
    try {
      const validationError = validateScanBody(req.body);
      if (validationError) return res.status(400).json({ error: validationError });

      const { employeeId, mails } = req.body;
      const findings = scan(mails);
      const result = await scanService.persistFindings(employeeId.trim(), findings);
      return res.json(result);
    } catch (err) {
      console.error('Scan error:', err.message);
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  router.post('/scan/async', allow('scanner'), ...applyScanLimit, (req, res) => {
    const validationError = validateScanBody(req.body);
    if (validationError) return res.status(400).json({ error: validationError });

    const { employeeId, mails } = req.body;

    try {
      const cleanEmployeeId = employeeId.trim();
      const jobId = scanQueue.enqueue(async () => {
        const findings = scan(mails);
        return scanService.persistFindings(cleanEmployeeId, findings);
      });
      return res.status(202).json({ jobId, status: 'queued' });
    } catch (err) {
      return res.status(err.status || 500).json({ error: err.message });
    }
  });

  router.get('/jobs/:id', allow('scanner', 'admin'), (req, res) => {
    const job = scanQueue.get(req.params.id);
    if (!job) return res.status(404).json({ error: 'job nahi mila' });
    return res.json(job);
  });

  router.post('/scan/image', allow('scanner'), ...applyExpensiveLimit, async (req, res) => {
    try {
      const { employeeId, imageBase64 } = req.body || {};
      if (
        typeof employeeId !== 'string' ||
        !employeeId.trim() ||
        typeof imageBase64 !== 'string' ||
        !imageBase64.trim()
      ) {
        return res.status(400).json({ error: 'employeeId aur imageBase64 chahiye' });
      }

      const stripped = imageBase64.replace(/^data:image\/[a-zA-Z0-9+-]+;base64,/, '');
      const buffer = Buffer.from(stripped, 'base64');
      if (buffer.length === 0 || buffer.length > 2 * 1024 * 1024) {
        return res.status(400).json({ error: 'image size 1B se 2MB ke beech honi chahiye' });
      }
      if (!isSupportedImageMagic(buffer)) {
        return res.status(400).json({ error: 'Sirf valid PNG, JPEG, ya WEBP image allowed hai' });
      }

      const { confidence, findings } = await scanImage(buffer);
      const { risk } = await scanService.persistFindings(employeeId.trim(), findings);
      return res.json({ confidence, risk, findings });
    } catch (err) {
      console.error('OCR scan error:', err.message);
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  router.post('/scan/redact', allow('scanner', 'admin'), ...applyScanLimit, (req, res) => {
    const { mails } = req.body || {};
    if (!Array.isArray(mails) || mails.length === 0 || mails.length > 100 || !mails.every((m) => typeof m === 'string' && m.length <= MAX_MAIL_CHARS)) {
      return res.status(400).json({ error: 'Valid mails array (1..100 items) chahiye' });
    }
    let totalRedacted = 0;
    const typeSet = new Set();
    const redactedMails = mails.map((mail) => {
      const r = redactPii(mail);
      totalRedacted += r.count;
      r.types.forEach((t) => typeSet.add(t));
      return r.redactedText;
    });
    return res.json({ redactedMails, totalRedacted, types: [...typeSet] });
  });

  return router;
}

module.exports = { createScanRouter };
