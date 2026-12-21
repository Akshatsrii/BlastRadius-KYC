const express = require('express');

function createScanRouter({ allow, scan, scanImage, scanQueue, scanService }) {
  const router = express.Router();

  router.post('/scan', allow('scanner'), async (req, res) => {
    try {
      const { employeeId, mails } = req.body || {};
      if (
        typeof employeeId !== 'string' ||
        !employeeId.trim() ||
        !Array.isArray(mails) ||
        !mails.every((m) => typeof m === 'string')
      ) {
        return res.status(400).json({ error: 'employeeId aur mails chahiye' });
      }

      const findings = scan(mails);
      const result = await scanService.persistFindings(employeeId.trim(), findings);
      return res.json(result);
    } catch (err) {
      console.error('Scan error:', err.message);
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  router.post('/scan/async', allow('scanner'), (req, res) => {
    const { employeeId, mails } = req.body || {};
    if (
      typeof employeeId !== 'string' ||
      !employeeId.trim() ||
      !Array.isArray(mails) ||
      !mails.every((m) => typeof m === 'string')
    ) {
      return res.status(400).json({ error: 'employeeId aur mails chahiye' });
    }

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

  router.post('/scan/image', allow('scanner'), async (req, res) => {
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

      const { confidence, findings } = await scanImage(buffer);
      const { risk } = await scanService.persistFindings(employeeId.trim(), findings);
      return res.json({ confidence, risk, findings });
    } catch (err) {
      console.error('OCR scan error:', err.message);
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  return router;
}

module.exports = { createScanRouter };
