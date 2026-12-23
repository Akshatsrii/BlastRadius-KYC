const express = require('express');

function csvEscape(val) {
  let str = String(val ?? '');
  // Neutralize spreadsheet formula injection (CWE-1236)
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  return /[,"\n]/.test(str) ? `"${str.replace(/"/g, '""')}"` : str;
}

function createAuditRouter({ allow, Audit, auditKey, verify }) {
  const router = express.Router();

  router.get('/audit/verify', allow('admin'), async (_req, res) => {
    try {
      const entries = await Audit.find().sort({ seq: 1 }).lean();
      return res.json({
        entries: entries.length,
        firstBadIndex: verify(entries, auditKey),
      });
    } catch (err) {
      console.error('Audit verify error:', err.message);
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  router.get('/audit/logs', allow('admin'), async (req, res) => {
    try {
      const limit = Math.min(Math.max(Number(req.query.limit) || 25, 1), 100);
      const logs = await Audit.find()
        .sort({ seq: -1 })
        .limit(limit)
        .select('seq username action status at hash -_id')
        .lean();
      return res.json(logs);
    } catch (err) {
      console.error('Audit logs error:', err.message);
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  router.get('/audit/export', allow('admin'), async (req, res) => {
    try {
      const logs = await Audit.find()
        .sort({ seq: 1 })
        .select('seq username action status at prev hash -_id')
        .lean();

      if (req.query.format === 'csv') {
        const header = 'seq,username,action,status,at,prev,hash';
        const rows = logs.map((l) =>
          [l.seq, l.username, l.action, l.status, l.at, l.prev, l.hash].map(csvEscape).join(',')
        );
        res.setHeader('Content-Type', 'text/csv; charset=utf-8');
        res.setHeader('Content-Disposition', 'attachment; filename="blastradius-audit.csv"');
        return res.send([header, ...rows].join('\n'));
      }

      res.setHeader('Content-Disposition', 'attachment; filename="blastradius-audit.json"');
      return res.json(logs);
    } catch (err) {
      console.error('Audit export error:', err.message);
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  return router;
}

module.exports = { createAuditRouter };
