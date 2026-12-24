const crypto = require('crypto');
const express = require('express');
const jwt = require('jsonwebtoken');
const argon2 = require('argon2');
const { rateLimit } = require('express-rate-limit');
const { encryptField, decryptField } = require('../security/cryptoVault');
const { generateSecret, verifyTotp, buildOtpAuthUri } = require('../security/totp');

const MAX_FAILED_LOGINS = 5;
const LOCK_DURATION_MS = 15 * 60 * 1000;

function createAuthRouter({ User, secret, allow, revokedTokens, vaultKey }) {
  const router = express.Router();
  const loginLimit = rateLimit({ windowMs: 15 * 60 * 1000, limit: 20 });
  const encKey = vaultKey || secret;

  router.post('/login', loginLimit, async (req, res) => {
    try {
      const { username, password, otp } = req.body || {};
      if (typeof username !== 'string' || typeof password !== 'string') {
        return res.status(400).json({ error: 'username aur password chahiye' });
      }
      const user = await User.findOne({ username });
      if (!user) {
        return res.status(401).json({ error: 'galat login' });
      }

      if (user.lockedUntil && new Date(user.lockedUntil).getTime() > Date.now()) {
        const retryAfterSec = Math.ceil((new Date(user.lockedUntil).getTime() - Date.now()) / 1000);
        return res.status(423).json({
          error: 'Account temporarily locked due to failed attempts',
          retryAfterSec,
        });
      }

      if (!(await argon2.verify(user.passwordHash, password))) {
        const nextFails = (user.failedLogins || 0) + 1;
        const update =
          nextFails >= MAX_FAILED_LOGINS
            ? { failedLogins: 0, lockedUntil: new Date(Date.now() + LOCK_DURATION_MS) }
            : { failedLogins: nextFails };
        await User.updateOne({ username: user.username }, update);
        return res.status(401).json({ error: 'galat login' });
      }

      if (user.mfaEnabled) {
        if (!otp) {
          return res.status(401).json({ error: 'MFA OTP code chahiye', mfaRequired: true });
        }
        const mfaSecret = decryptField(user.mfaSecretEnc, encKey);
        if (!verifyTotp(mfaSecret, otp)) {
          return res.status(401).json({ error: 'Galat MFA OTP', mfaRequired: true });
        }
      }

      if (user.failedLogins || user.lockedUntil) {
        await User.updateOne({ username: user.username }, { failedLogins: 0, $unset: { lockedUntil: 1 } });
      }

      const jti = crypto.randomUUID();
      req.user = { username: user.username, role: user.role, jti };
      return res.json({
        token: jwt.sign(
          { username: user.username, role: user.role, jti },
          secret,
          { expiresIn: '1h', issuer: 'blastradius-kyc' }
        ),
        username: user.username,
        role: user.role,
        mfaEnabled: Boolean(user.mfaEnabled),
      });
    } catch (err) {
      console.error('Login error:', err.message);
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  if (allow) {
    if (revokedTokens) {
      router.post('/logout', allow('admin', 'scanner'), (req, res) => {
        if (req.user?.jti) {
          revokedTokens.set(req.user.jti, true);
        }
        return res.json({ ok: true, revoked: Boolean(req.user?.jti) });
      });
    }

    router.post('/mfa/setup', allow('admin', 'scanner'), async (req, res) => {
      try {
        const mfaSecret = generateSecret();
        const mfaSecretEnc = encryptField(mfaSecret, encKey);
        await User.updateOne(
          { username: req.user.username },
          { mfaSecretEnc, mfaEnabled: false }
        );
        return res.json({
          secret: mfaSecret,
          otpauthUri: buildOtpAuthUri({ account: req.user.username, secret: mfaSecret }),
        });
      } catch (err) {
        console.error('MFA setup error:', err.message);
        return res.status(500).json({ error: 'Internal server error' });
      }
    });

    router.post('/mfa/verify', allow('admin', 'scanner'), async (req, res) => {
      try {
        const { otp } = req.body || {};
        const user = await User.findOne({ username: req.user.username });
        if (!user || !user.mfaSecretEnc) {
          return res.status(400).json({ error: 'Pehle /mfa/setup chalao' });
        }
        const mfaSecret = decryptField(user.mfaSecretEnc, encKey);
        if (!verifyTotp(mfaSecret, otp)) {
          return res.status(401).json({ error: 'Galat MFA OTP' });
        }
        await User.updateOne({ username: req.user.username }, { mfaEnabled: true });
        return res.json({ ok: true, mfaEnabled: true });
      } catch (err) {
        console.error('MFA verify error:', err.message);
        return res.status(500).json({ error: 'Internal server error' });
      }
    });
  }

  return router;
}

module.exports = { createAuthRouter };
