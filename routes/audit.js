const express = require('express');
const { buildAuditProof } = require('../audit');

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

  router.get('/audit/proof', allow('admin'), async (_req, res) => {
    try {
      const entries = await Audit.find().sort({ seq: 1 }).lean();
      return res.json(buildAuditProof(entries, auditKey));
    } catch (err) {
      console.error('Audit proof error:', err.message);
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

  router.get('/audit/alerts', allow('admin'), async (_req, res) => {
    try {
      const entries = await Audit.find().sort({ seq: 1 }).lean();
      const firstBadIndex = verify(entries, auditKey);
      const recent = entries.slice(-200);

      let unauthorized401 = 0;
      let forbidden403 = 0;
      let serverErrors5xx = 0;

      for (const e of recent) {
        if (e.status === 401) unauthorized401 += 1;
        else if (e.status === 403) forbidden403 += 1;
        else if (e.status >= 500) serverErrors5xx += 1;
      }

      const alerts = [];
      if (firstBadIndex !== -1) {
        alerts.push({ severity: 'critical', code: 'AUDIT_CHAIN_TAMPERED', detail: `Hash chain broken at index ${firstBadIndex}` });
      }
      if (unauthorized401 >= 3) {
        alerts.push({ severity: 'high', code: 'AUTH_FAILURE_SPIKE', detail: `${unauthorized401} failed authentication (401) attempts in last ${recent.length} events` });
      }
      if (forbidden403 >= 2) {
        alerts.push({ severity: 'medium', code: 'RBAC_PROBE_DETECTED', detail: `${forbidden403} forbidden (403) privilege checks triggered` });
      }
      if (serverErrors5xx > 0) {
        alerts.push({ severity: 'medium', code: 'SERVER_ERROR_SPIKE', detail: `${serverErrors5xx} 5xx server errors recorded` });
      }

      return res.json({
        checkedEntries: entries.length,
        chainIntact: firstBadIndex === -1,
        counts: { unauthorized401, forbidden403, serverErrors5xx },
        alerts,
      });
    } catch (err) {
      console.error('Audit alerts error:', err.message);
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  return router;
}

module.exports = { createAuditRouter };
