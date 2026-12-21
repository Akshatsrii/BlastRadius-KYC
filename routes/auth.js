const express = require('express');
const jwt = require('jsonwebtoken');
const argon2 = require('argon2');
const { rateLimit } = require('express-rate-limit');

function createAuthRouter({ User, secret }) {
  const router = express.Router();
  const loginLimit = rateLimit({ windowMs: 15 * 60 * 1000, limit: 20 });

  router.post('/login', loginLimit, async (req, res) => {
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

  return router;
}

module.exports = { createAuthRouter };
