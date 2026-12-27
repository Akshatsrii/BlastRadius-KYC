require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const { verifyServiceAuth } = require('../../packages/shared/serviceAuth');
const DefaultAudit = require('../../models/Audit');
const { record, verify, buildAuditProof } = require('../../audit');
const { createPgPool } = require('../../db/pgPool');
const { createPgModels } = require('../../db/pgRepositories');

function csvEscape(val) {
  let str = String(val ?? '');
  if (/^[=+\-@\t\r]/.test(str)) str = `'${str}`;
  return /[,"\n]/.test(str) ? `"${str.replace(/"/g, '""')}"` : str;
}

function createAuditServiceApp({ auditKey, serviceSecret, models = {} } = {}) {
  const Audit = models.Audit || DefaultAudit;
  if (!auditKey || auditKey.length < 32) throw new Error('AUDIT_KEY kam se kam 32 chars');
  if (!serviceSecret || serviceSecret.length < 32) throw new Error('SERVICE_HMAC_SECRET kam se kam 32 chars');

  const app = express();
  app.use(
    express.json({
      limit: '1mb',
      verify: (req, _res, buf) => {
        req.rawBody = buf.toString('utf8');
      },
    })
  );

  app.get('/health', (_req, res) => res.json({ ok: true, service: 'audit-svc' }));

  const guard = verifyServiceAuth(serviceSecret);

  app.post('/internal/audit/record', guard, async (req, res) => {
    try {
      const { username, action, status } = req.body || {};
      if (typeof action !== 'string' || typeof status !== 'number') {
        return res.status(400).json({ error: 'action and numeric status are required' });
      }
      await record({ username: username || 'unknown', action, status }, auditKey, Audit);
      return res.status(202).json({ ok: true });
    } catch (err) {
      return res.status(500).json({ error: err.message });
    }
  });

  app.get('/internal/audit/verify', guard, async (_req, res) => {
    try {
      const entries = await Audit.find().sort({ seq: 1 }).lean();
      return res.json({ entries: entries.length, firstBadIndex: verify(entries, auditKey) });
    } catch (err) {
      return res.status(500).json({ error: err.message });
    }
  });

  app.get('/internal/audit/proof', guard, async (_req, res) => {
    try {
      const entries = await Audit.find().sort({ seq: 1 }).lean();
      return res.json(buildAuditProof(entries, auditKey));
    } catch (err) {
      return res.status(500).json({ error: err.message });
    }
  });

  app.get('/internal/audit/logs', guard, async (req, res) => {
    try {
      const limit = Math.min(Math.max(Number(req.query.limit) || 25, 1), 100);
      const logs = await Audit.find()
        .sort({ seq: -1 })
        .limit(limit)
        .select('seq username action status at hash -_id')
        .lean();
      return res.json(logs);
    } catch (err) {
      return res.status(500).json({ error: err.message });
    }
  });

  app.get('/internal/audit/alerts', guard, async (_req, res) => {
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
      if (firstBadIndex !== -1) alerts.push({ severity: 'critical', code: 'AUDIT_CHAIN_TAMPERED', detail: `Hash chain broken at index ${firstBadIndex}` });
      if (unauthorized401 >= 3) alerts.push({ severity: 'high', code: 'AUTH_FAILURE_SPIKE', detail: `${unauthorized401} failed auth attempts` });
      if (forbidden403 >= 2) alerts.push({ severity: 'medium', code: 'RBAC_PROBE_DETECTED', detail: `${forbidden403} RBAC 403 denials` });
      if (serverErrors5xx > 0) alerts.push({ severity: 'medium', code: 'SERVER_ERROR_SPIKE', detail: `${serverErrors5xx} 5xx errors` });

      return res.json({
        checkedEntries: entries.length,
        chainIntact: firstBadIndex === -1,
        counts: { unauthorized401, forbidden403, serverErrors5xx },
        alerts,
      });
    } catch (err) {
      return res.status(500).json({ error: err.message });
    }
  });

  app.get('/internal/audit/export', guard, async (req, res) => {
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
        return res.send([header, ...rows].join('\n'));
      }
      return res.json(logs);
    } catch (err) {
      return res.status(500).json({ error: err.message });
    }
  });

  return app;
}

if (require.main === module) {
  const PORT = Number(process.env.AUDIT_SVC_PORT) || 3003;
  const HOST = process.env.HOST || '127.0.0.1';
  const MONGO_URI = process.env.MONGO_URI || 'mongodb://127.0.0.1:27017/blastradius';
  const serviceSecret = process.env.SERVICE_HMAC_SECRET || process.env.AUDIT_KEY;

  (async () => {
    let models = {};
    if (process.env.DATABASE_URL) {
      const pool = createPgPool(process.env.DATABASE_URL);
      await pool.query('SELECT 1');
      models = createPgModels(pool);
    } else {
      await mongoose.connect(MONGO_URI);
    }
    const app = createAuditServiceApp({ auditKey: process.env.AUDIT_KEY, serviceSecret, models });
    app.listen(PORT, HOST, () => console.log(`audit-svc ready on ${HOST}:${PORT}`));
  })().catch((err) => {
    console.error('audit-svc DB failed:', err.message);
    process.exit(1);
  });
}

module.exports = { createAuditServiceApp };
