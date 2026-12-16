const express = require('express');
const jwt = require('jsonwebtoken');
const argon2 = require('argon2');
const { rateLimit } = require('express-rate-limit');
const { scan } = require('./scanner');
const fixes = require('./fixes');
const draftReminder = require('./assist');
const Scan = require('./models/Scan');
const User = require('./models/User');
const Audit = require('./models/Audit');
const Task = require('./models/Task');
const { record, verify } = require('./audit');

module.exports = function createApp(secret, auditKey, { draft = draftReminder } = {}) {
  if (!secret || secret.length < 32) {
    throw new Error('JWT_SECRET kam se kam 32 characters');
  }
  if (!auditKey || auditKey.length < 32) {
    throw new Error('AUDIT_KEY kam se kam 32 characters');
  }

  const app = express();
  app.use(express.json({ limit: '1mb' }));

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

  const allow = (role) => (req, res, next) => {
    let user;
    try {
      const auth = req.headers.authorization || '';
      const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
      user = jwt.verify(token, secret, { algorithms: ['HS256'] });
    } catch {
      return res.status(401).json({ error: 'login karo' });
    }
    req.user = user;
    if (user.role !== role) {
      return res.status(403).json({ error: 'permission nahi hai' });
    }
    return next();
  };

  const loginLimit = rateLimit({ windowMs: 15 * 60 * 1000, limit: 10 });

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

      const cleanEmployeeId = employeeId.trim();
      const findings = scan(mails);
      const risk = findings.reduce((s, f) => s + f.weight, 0);
      await Scan.create({ employeeId: cleanEmployeeId, risk, findings });

      const present = [...new Set(findings.map((f) => f.type))];

      // Data no longer present in rescan: mark approved task as verified
      await Task.updateMany(
        { employeeId: cleanEmployeeId, status: 'approved', type: { $nin: present } },
        { status: 'verified' }
      );

      // Data still present in rescan after approval: reopen as pending
      await Task.updateMany(
        { employeeId: cleanEmployeeId, status: 'approved', type: { $in: present } },
        { status: 'pending', $unset: { approvedBy: 1 } }
      );

      for (const fix of fixes(findings)) {
        await Task.updateOne(
          { employeeId: cleanEmployeeId, type: fix.type, status: 'pending' },
          { $setOnInsert: { action: fix.action } },
          { upsert: true }
        );
      }

      return res.json({ risk, findings });
    } catch (err) {
      console.error('Scan error:', err.message);
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  app.get('/risk', allow('admin'), async (_req, res) => {
    try {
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
      return res.json(list);
    } catch (err) {
      console.error('Risk error:', err.message);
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
      if (!/^[a-f\d]{24}$/i.test(req.params.id)) {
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
      if (!/^[a-f\d]{24}$/i.test(req.params.id)) {
        return res.status(400).json({ error: 'galat id' });
      }
      const task = await Task.findById(req.params.id);
      if (!task) {
        return res.status(404).json({ error: 'task nahi mila' });
      }
      const text = await draft([{ type: task.type }]);
      return res.json({ draft: text });
    } catch (err) {
      if (err.status === 503) {
        return res.status(503).json({ error: err.message });
      }
      console.error('Draft error:', err.message);
      return res.status(500).json({ error: 'Internal server error' });
    }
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

  return app;
};
