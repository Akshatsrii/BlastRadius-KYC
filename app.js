const express = require('express');
const jwt = require('jsonwebtoken');
const argon2 = require('argon2');
const { rateLimit } = require('express-rate-limit');
const { scan } = require('./scanner');
const fixes = require('./fixes');
const draftReminder = require('./assist');
const { scanImageBuffer } = require('./ocr');
const { LruCache } = require('./cache');
const { JobQueue } = require('./queue');
const { PolicyRag } = require('./rag');
const { analyzeBlastRadius } = require('./graph');
const Scan = require('./models/Scan');
const User = require('./models/User');
const Audit = require('./models/Audit');
const Task = require('./models/Task');
const AccessEdge = require('./models/AccessEdge');
const { record, verify } = require('./audit');

const OBJECT_ID_RE = /^[a-f\d]{24}$/i;

module.exports = function createApp(
  secret,
  auditKey,
  {
    draft = draftReminder,
    scanImage = scanImageBuffer,
    rag = new PolicyRag(),
  } = {}
) {
  if (!secret || secret.length < 32) {
    throw new Error('JWT_SECRET kam se kam 32 characters');
  }
  if (!auditKey || auditKey.length < 32) {
    throw new Error('AUDIT_KEY kam se kam 32 characters');
  }

  const app = express();
  const riskCache = new LruCache({ maxEntries: 200, ttlMs: 30_000 });
  const scanQueue = new JobQueue({ concurrency: 2, maxQueueSize: 50 });

  app.use(express.json({ limit: '4mb' }));

  app.use((req, res, next) => {
    const action = `${req.method} ${req.path}`;
    res.on('finish', () => {
      record(
        { username: req.user?.username || 'unknown', action, status: res.statusCode },
        auditKey
      );
    });
    next();
  });

  const allow = (...roles) => (req, res, next) => {
    let user;
    try {
      const auth = req.headers.authorization || '';
      const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
      user = jwt.verify(token, secret, { algorithms: ['HS256'] });
    } catch {
      return res.status(401).json({ error: 'login karo' });
    }
    req.user = user;
    if (!roles.includes(user.role)) {
      return res.status(403).json({ error: 'permission nahi hai' });
    }
    return next();
  };

  async function persistFindings(employeeId, findings) {
    const risk = findings.reduce((s, f) => s + f.weight, 0);
    await Scan.create({ employeeId, risk, findings });

    const present = [...new Set(findings.map((f) => f.type))];

    await Task.updateMany(
      { employeeId, status: 'approved', type: { $nin: present } },
      { status: 'verified' }
    );
    await Task.updateMany(
      { employeeId, status: 'approved', type: { $in: present } },
      { status: 'pending', $unset: { approvedBy: 1 } }
    );

    const fixList = fixes(findings);
    if (fixList.length > 0) {
      await Task.bulkWrite(
        fixList.map((fix) => ({
          updateOne: {
            filter: { employeeId, type: fix.type, status: 'pending' },
            update: { $setOnInsert: { action: fix.action } },
            upsert: true,
          },
        }))
      );
    }

    riskCache.invalidatePrefix('risk:');
    return { risk, findings };
  }

  const loginLimit = rateLimit({ windowMs: 15 * 60 * 1000, limit: 20 });

  app.get('/health', (_req, res) => {
    res.json({
      ok: true,
      cache: riskCache.stats(),
      queue: scanQueue.stats(),
      policyChunks: rag.chunks.length,
    });
  });

  app.post('/login', loginLimit, async (req, res) => {
    try {
      const { username, password } = req.body || {};
      if (typeof username !== 'string' || typeof password !== 'string') {
        return res.status(400).json({ error: 'username aur password chahiye' });
      }
      const user = await User.findOne({ username });
      if (!user || !(await argon2.verify(user.passwordHash, password))) {
        return res.status(401).json({ error: 'galat login' });
      }
      req.user = { username: user.username, role: user.role };
      return res.json({
        token: jwt.sign(
          { username: user.username, role: user.role },
          secret,
          { expiresIn: '1h' }
        ),
        username: user.username,
        role: user.role,
      });
    } catch (err) {
      console.error('Login error:', err.message);
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  app.post('/scan', allow('scanner'), async (req, res) => {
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
      const result = await persistFindings(employeeId.trim(), findings);
      return res.json(result);
    } catch (err) {
      console.error('Scan error:', err.message);
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  app.post('/scan/async', allow('scanner'), (req, res) => {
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
        return persistFindings(cleanEmployeeId, findings);
      });
      return res.status(202).json({ jobId, status: 'queued' });
    } catch (err) {
      return res.status(err.status || 500).json({ error: err.message });
    }
  });

  app.get('/jobs/:id', allow('scanner', 'admin'), (req, res) => {
    const job = scanQueue.get(req.params.id);
    if (!job) return res.status(404).json({ error: 'job nahi mila' });
    return res.json(job);
  });

  app.post('/scan/image', allow('scanner'), async (req, res) => {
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
      const { risk } = await persistFindings(employeeId.trim(), findings);
      return res.json({ confidence, risk, findings });
    } catch (err) {
      console.error('OCR scan error:', err.message);
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  app.get('/risk', allow('admin'), async (_req, res) => {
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
      console.error('Risk error:', err.message);
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  app.get('/blast-radius/:employeeId', allow('admin'), async (req, res) => {
    try {
      const employeeId = req.params.employeeId.trim();
      if (!employeeId) return res.status(400).json({ error: 'employeeId chahiye' });

      const [edges, latestScan] = await Promise.all([
        AccessEdge.find().lean(),
        Scan.findOne({ employeeId }).sort({ createdAt: -1 }).lean(),
      ]);

      const graph = analyzeBlastRadius(employeeId, edges);
      return res.json({
        ...graph,
        scanRisk: latestScan ? latestScan.risk : 0,
        findings: latestScan ? latestScan.findings : [],
      });
    } catch (err) {
      console.error('Blast radius error:', err.message);
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  app.post('/graph/edges', allow('admin'), async (req, res) => {
    try {
      const { from, to, toType, relation, sensitivity, recordsExposed } = req.body || {};
      if (typeof from !== 'string' || !from.trim() || typeof to !== 'string' || !to.trim()) {
        return res.status(400).json({ error: 'from aur to chahiye' });
      }
      const edge = await AccessEdge.findOneAndUpdate(
        { from: from.trim(), to: to.trim() },
        {
          toType: toType || 'shared_drive',
          relation: relation || 'reads_drive',
          sensitivity: Number(sensitivity) || 5,
          recordsExposed: Number(recordsExposed) || 0,
        },
        { upsert: true, returnDocument: 'after' }
      );
      return res.json(edge);
    } catch (err) {
      console.error('Graph edge error:', err.message);
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  app.get('/tasks', allow('admin'), async (_req, res) => {
    try {
      const list = await Task.find({ status: 'pending' }).sort({ createdAt: -1 }).lean();
      return res.json(list);
    } catch (err) {
      console.error('Tasks fetch error:', err.message);
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  app.post('/tasks/:id/approve', allow('admin'), async (req, res) => {
    try {
      if (!OBJECT_ID_RE.test(req.params.id)) {
        return res.status(400).json({ error: 'galat id' });
      }
      const task = await Task.findOneAndUpdate(
        { _id: req.params.id, status: 'pending' },
        { status: 'approved', approvedBy: req.user.username },
        { returnDocument: 'after' }
      );
      if (!task) {
        return res.status(404).json({ error: 'pending task nahi mila' });
      }
      return res.json(task);
    } catch (err) {
      console.error('Task approve error:', err.message);
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  app.post('/tasks/:id/draft', allow('admin'), async (req, res) => {
    try {
      if (!OBJECT_ID_RE.test(req.params.id)) {
        return res.status(400).json({ error: 'galat id' });
      }
      const task = await Task.findById(req.params.id);
      if (!task) {
        return res.status(404).json({ error: 'task nahi mila' });
      }
      const citations = rag.retrieve(`${task.type} ${task.action}`, 2);
      const text = await draft([{ type: task.type }], undefined, citations);
      return res.json({ draft: text, citations });
    } catch (err) {
      if (err.status === 503) {
        return res.status(503).json({ error: err.message });
      }
      console.error('Draft error:', err.message);
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  app.post('/rag/query', allow('admin', 'scanner'), (req, res) => {
    const { query, topK } = req.body || {};
    if (typeof query !== 'string' || !query.trim()) {
      return res.status(400).json({ error: 'query chahiye' });
    }
    const k = Math.min(Math.max(Number(topK) || 3, 1), 8);
    const matches = rag.retrieve(query.trim(), k);
    return res.json({ query: query.trim(), matches });
  });

  app.get('/audit/verify', allow('admin'), async (_req, res) => {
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

  app.get('/audit/logs', allow('admin'), async (req, res) => {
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

  return app;
};
