require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const { verifyServiceAuth } = require('../../packages/shared/serviceAuth');
const { encryptField, blindIndex } = require('../../security/cryptoVault');
const { redactPii } = require('../../security/piiGuard');
const { scan } = require('../../scanner');
const { scanImageBuffer } = require('../../ocr');
const { LruCache } = require('../../cache');
const { JobQueue } = require('../../queue');
const { createScanService } = require('../../services/scanService');
const { computeCompliancePosture } = require('../../compliance');
const DefaultScan = require('../../models/Scan');
const DefaultTask = require('../../models/Task');
const DefaultVaultToken = require('../../models/VaultToken');
const { createPgPool } = require('../../db/pgPool');
const { createPgModels } = require('../../db/pgRepositories');

const OBJECT_ID_RE = /^(?:[a-f\d]{24}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/i;
const VALID_STATUSES = new Set(['pending', 'approved', 'verified', 'rejected']);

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

function createScannerServiceApp({
  serviceSecret,
  vaultKey,
  scanImage = scanImageBuffer,
  vaultModel,
  models = {},
} = {}) {
  const Scan = models.Scan || DefaultScan;
  const Task = models.Task || DefaultTask;
  const effectiveVault = vaultModel || models.VaultToken || DefaultVaultToken;
  if (!serviceSecret || serviceSecret.length < 32) {
    throw new Error('SERVICE_HMAC_SECRET must be at least 32 characters');
  }
  if (!vaultKey || vaultKey.length < 32) {
    throw new Error('VAULT_KEY must be at least 32 characters');
  }

  const app = express();
  const riskCache = new LruCache({ maxEntries: 200, ttlMs: 30_000 });
  const scanQueue = new JobQueue({ concurrency: 2, maxQueueSize: 50 });
  const scanService = createScanService({ Scan, Task, riskCache });

  app.use(
    express.json({
      limit: '4mb',
      verify: (req, _res, buf) => {
        req.rawBody = buf.toString('utf8');
      },
    })
  );

  app.get('/health', (_req, res) =>
    res.json({ ok: true, service: 'scanner-svc', cache: riskCache.stats(), queue: scanQueue.stats() })
  );

  const guard = verifyServiceAuth(serviceSecret);

  async function recordVaultTokens(employeeId, findings) {
    if (!findings || findings.length === 0) return;
    const ops = findings.map((f, idx) => {
      const tokenHash = blindIndex(f.type, `${employeeId}:${f.type}:${idx}`, vaultKey);
      const metaEnc = encryptField(
        JSON.stringify({ type: f.type, weight: f.weight, recordedAt: Date.now() }),
        vaultKey
      );
      return {
        updateOne: {
          filter: { employeeId, blindHash: tokenHash },
          update: { $set: { type: f.type, metaEnc } },
          upsert: true,
        },
      };
    });
    await effectiveVault.bulkWrite(ops);
  }

  app.post('/internal/scan', guard, async (req, res) => {
    try {
      const { employeeId, mails } = req.body || {};
      if (
        typeof employeeId !== 'string' ||
        !employeeId.trim() ||
        employeeId.trim().length > 80 ||
        !Array.isArray(mails) ||
        mails.length > 500 ||
        !mails.every((m) => typeof m === 'string' && m.length <= 50_000)
      ) {
        return res.status(400).json({ error: 'Valid employeeId and mails array are required' });
      }
      const cleanId = employeeId.trim();
      const findings = scan(mails);
      const result = await scanService.persistFindings(cleanId, findings);
      await recordVaultTokens(cleanId, findings);
      return res.json(result);
    } catch (err) {
      return res.status(500).json({ error: err.message });
    }
  });

  app.post('/internal/scan/async', guard, (req, res) => {
    const { employeeId, mails } = req.body || {};
    if (
      typeof employeeId !== 'string' ||
      !employeeId.trim() ||
      !Array.isArray(mails) ||
      mails.length > 500 ||
      !mails.every((m) => typeof m === 'string' && m.length <= 50_000)
    ) {
      return res.status(400).json({ error: 'Valid employeeId and mails array are required' });
    }
    const cleanId = employeeId.trim();
    const jobId = scanQueue.enqueue(async () => {
      const findings = scan(mails);
      const result = await scanService.persistFindings(cleanId, findings);
      await recordVaultTokens(cleanId, findings);
      return result;
    });
    return res.status(202).json({ jobId, status: 'queued' });
  });

  app.get('/internal/jobs/:id', guard, (req, res) => {
    const job = scanQueue.get(req.params.id);
    if (!job) return res.status(404).json({ error: 'Job not found' });
    return res.json(job);
  });

  app.post('/internal/scan/image', guard, async (req, res) => {
    try {
      const { employeeId, imageBase64 } = req.body || {};
      if (typeof employeeId !== 'string' || !employeeId.trim() || typeof imageBase64 !== 'string') {
        return res.status(400).json({ error: 'employeeId and imageBase64 are required' });
      }
      const stripped = imageBase64.replace(/^data:image\/[a-zA-Z0-9+-]+;base64,/, '');
      const buffer = Buffer.from(stripped, 'base64');
      if (buffer.length === 0 || buffer.length > 2 * 1024 * 1024 || !isSupportedImageMagic(buffer)) {
        return res.status(400).json({ error: 'Valid PNG/JPEG/WEBP image (<=2MB) is required' });
      }
      const cleanId = employeeId.trim();
      const { confidence, findings } = await scanImage(buffer);
      const { risk } = await scanService.persistFindings(cleanId, findings);
      await recordVaultTokens(cleanId, findings);
      return res.json({ confidence, risk, findings });
    } catch (err) {
      return res.status(500).json({ error: err.message });
    }
  });

  app.post('/internal/scan/redact', guard, (req, res) => {
    const { mails } = req.body || {};
    if (!Array.isArray(mails) || mails.length === 0 || mails.length > 100 || !mails.every((m) => typeof m === 'string' && m.length <= 50_000)) {
      return res.status(400).json({ error: 'Valid mails array is required' });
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

  app.get('/internal/risk', guard, async (_req, res) => {
    try {
      const cached = riskCache.get('risk:all');
      if (cached) {
        res.set('X-Cache', 'HIT');
        return res.json(cached);
      }
      const list = await Scan.aggregate([
        { $sort: { createdAt: -1 } },
        {
          $group: {
            _id: '$employeeId',
            risk: { $first: '$risk' },
            findings: { $first: '$findings' },
            scannedAt: { $first: '$createdAt' },
          },
        },
        { $sort: { risk: -1 } },
      ]);
      riskCache.set('risk:all', list);
      res.set('X-Cache', 'MISS');
      return res.json(list);
    } catch (err) {
      return res.status(500).json({ error: err.message });
    }
  });

  app.get('/internal/risk/:employeeId/history', guard, async (req, res) => {
    try {
      const employeeId = req.params.employeeId.trim();
      const history = await Scan.find({ employeeId })
        .sort({ createdAt: 1 })
        .limit(30)
        .select('risk findings createdAt -_id')
        .lean();
      const latestRisk = history.length > 0 ? history[history.length - 1].risk : 0;
      const prevRisk = history.length > 1 ? history[history.length - 2].risk : latestRisk;
      const delta = latestRisk - prevRisk;
      return res.json({ employeeId, latestRisk, delta, spike: delta >= 10, history });
    } catch (err) {
      return res.status(500).json({ error: err.message });
    }
  });

  app.get('/internal/tasks', guard, async (req, res) => {
    try {
      const requested = String(req.query.status || 'pending').trim().toLowerCase();
      const filter =
        requested === 'all'
          ? {}
          : { status: VALID_STATUSES.has(requested) ? requested : 'pending' };
      return res.json(await Task.find(filter).sort({ createdAt: -1 }).lean());
    } catch (err) {
      return res.status(500).json({ error: err.message });
    }
  });

  app.post('/internal/tasks/:id/approve', guard, async (req, res) => {
    try {
      if (!OBJECT_ID_RE.test(req.params.id)) return res.status(400).json({ error: 'Invalid task id' });
      const approvedBy = String(req.body?.approvedBy || 'admin');
      const task = await Task.findOneAndUpdate(
        { _id: req.params.id, status: 'pending' },
        { status: 'approved', approvedBy },
        { returnDocument: 'after' }
      );
      if (!task) return res.status(404).json({ error: 'Pending task not found' });
      return res.json(task);
    } catch (err) {
      return res.status(500).json({ error: err.message });
    }
  });

  app.post('/internal/tasks/:id/co-approve', guard, async (req, res) => {
    try {
      if (!OBJECT_ID_RE.test(req.params.id)) return res.status(400).json({ error: 'Invalid task id' });
      const coApprover = String(req.body?.approvedBy || 'admin');
      const existing = await Task.findById(req.params.id);
      if (!existing || existing.status !== 'approved') {
        return res.status(404).json({ error: 'Approved task not found' });
      }
      if (existing.approvedBy && existing.approvedBy === coApprover) {
        return res.status(409).json({ error: '4-eyes policy: second approver must be a different admin' });
      }
      existing.secondApprovedBy = coApprover;
      await existing.save();
      return res.json(existing);
    } catch (err) {
      return res.status(500).json({ error: err.message });
    }
  });

  app.post('/internal/tasks/:id/reject', guard, async (req, res) => {
    try {
      if (!OBJECT_ID_RE.test(req.params.id)) return res.status(400).json({ error: 'Invalid task id' });
      const reason = String(req.body?.reason || 'Marked as false positive').slice(0, 240);
      const approvedBy = String(req.body?.approvedBy || 'admin');
      const task = await Task.findOneAndUpdate(
        { _id: req.params.id, status: { $in: ['pending', 'approved'] } },
        { status: 'rejected', rejectionReason: reason, approvedBy },
        { returnDocument: 'after' }
      );
      if (!task) return res.status(404).json({ error: 'Active task not found' });
      return res.json(task);
    } catch (err) {
      return res.status(500).json({ error: err.message });
    }
  });

  app.get('/internal/compliance/posture', guard, async (req, res) => {
    try {
      const latestScans = await Scan.aggregate([
        { $sort: { createdAt: -1 } },
        { $group: { _id: '$employeeId', risk: { $first: '$risk' }, findings: { $first: '$findings' } } },
      ]);
      const tasks = await Task.find().select('status slaDueAt type').lean();
      const chainIntact = req.query.chainIntact !== 'false';
      return res.json(computeCompliancePosture({ latestScans, tasks, chainIntact }));
    } catch (err) {
      return res.status(500).json({ error: err.message });
    }
  });

  app.get('/internal/vault/:employeeId', guard, async (req, res) => {
    try {
      const tokens = await effectiveVault
        .find({ employeeId: req.params.employeeId.trim() })
        .select('employeeId type blindHash createdAt -_id')
        .lean();
      return res.json({ employeeId: req.params.employeeId.trim(), tokens });
    } catch (err) {
      return res.status(500).json({ error: err.message });
    }
  });

  return app;
}

let scannerAppPromise = null;
async function initScannerService() {
  if (!scannerAppPromise) {
    scannerAppPromise = (async () => {
      let models = {};
      if (process.env.DATABASE_URL) {
        const pool = createPgPool(process.env.DATABASE_URL);
        await pool.query('SELECT 1');
        models = createPgModels(pool);
      } else if (mongoose.connection.readyState === 0) {
        const MONGO_URI = process.env.MONGO_URI || 'mongodb://127.0.0.1:27017/blastradius';
        await mongoose.connect(MONGO_URI);
      }
      const serviceSecret = process.env.SERVICE_HMAC_SECRET || process.env.AUDIT_KEY;
      const vaultKey = process.env.VAULT_KEY || process.env.JWT_SECRET;
      return createScannerServiceApp({ serviceSecret, vaultKey, models });
    })().catch((err) => {
      scannerAppPromise = null;
      throw err;
    });
  }
  return scannerAppPromise;
}

const vercelScannerApp = express();
vercelScannerApp.use(async (req, res, next) => {
  try {
    const inner = await initScannerService();
    return inner(req, res, next);
  } catch (err) {
    console.error('scanner-svc init failed:', err.message);
    return res.status(500).json({ error: 'Scanner service initialization failed' });
  }
});

if (require.main === module && !process.env.VERCEL) {
  const PORT = Number(process.env.SCANNER_SVC_PORT || process.env.PORT) || 3001;
  const HOST = process.env.HOST || '127.0.0.1';
  initScannerService()
    .then(() => {
      vercelScannerApp.listen(PORT, HOST, () => console.log(`scanner-svc ready on ${HOST}:${PORT}`));
    })
    .catch((err) => {
      console.error('scanner-svc DB failed:', err.message);
      process.exit(1);
    });
}

vercelScannerApp.createScannerServiceApp = createScannerServiceApp;
module.exports = vercelScannerApp;
