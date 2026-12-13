const express = require('express');
const jwt = require('jsonwebtoken');
const argon2 = require('argon2');
const { rateLimit } = require('express-rate-limit');
const { scan } = require('./scanner');
const Scan = require('./models/Scan');
const User = require('./models/User');

module.exports = function createApp(secret) {
  if (!secret || secret.length < 32) {
    throw new Error('JWT_SECRET kam se kam 32 characters');
  }

  const app = express();
  app.use(express.json({ limit: '1mb' }));

  const allow = (role) => (req, res, next) => {
    let user;
    try {
      const auth = req.headers.authorization || '';
      const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
      user = jwt.verify(token, secret, { algorithms: ['HS256'] });
    } catch {
      return res.status(401).json({ error: 'login karo' });
    }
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
      return res.json({
        token: jwt.sign({ role: user.role }, secret, { expiresIn: '1h' }),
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
      const risk = findings.reduce((s, f) => s + f.weight, 0);
      await Scan.create({ employeeId: employeeId.trim(), risk, findings });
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

  return app;
};
