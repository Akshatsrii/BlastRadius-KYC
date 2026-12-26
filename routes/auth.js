const crypto = require('crypto');
const express = require('express');
const jwt = require('jsonwebtoken');
const argon2 = require('argon2');
const { rateLimit } = require('express-rate-limit');
const { encryptField, decryptField } = require('../security/cryptoVault');
const { generateSecret, verifyTotp, buildOtpAuthUri } = require('../security/totp');
const { EXPECTED_ISSUER, EXPECTED_AUDIENCE } = require('../middleware/auth');

const MAX_FAILED_LOGINS = 5;
const LOCK_DURATION_MS = 15 * 60 * 1000;
const DUMMY_HASH_PROMISE = argon2.hash('BlastRadius-Timing-Equalizer-2026!');

function isStrongPassword(pw) {
  return (
    typeof pw === 'string' &&
    pw.length >= 12 &&
    pw.length <= 128 &&
    /[a-z]/.test(pw) &&
    /[A-Z]/.test(pw) &&
    /\d/.test(pw) &&
    /[^a-zA-Z0-9]/.test(pw)
  );
}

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
        // Equalize response timing against username enumeration
        await argon2.verify(await DUMMY_HASH_PROMISE, password).catch(() => false);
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
          { expiresIn: '1h', issuer: EXPECTED_ISSUER, audience: EXPECTED_AUDIENCE }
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
    router.get('/session', allow('admin', 'scanner'), async (req, res) => {
      try {
        const user = await User.findOne({ username: req.user.username });
        return res.json({
          username: req.user.username,
          role: req.user.role,
          mfaEnabled: Boolean(user?.mfaEnabled),
          expiresAt: req.user.exp ? new Date(req.user.exp * 1000).toISOString() : null,
        });
      } catch (err) {
        console.error('Session error:', err.message);
        return res.status(500).json({ error: 'Internal server error' });
      }
    });

    router.post('/password/change', allow('admin', 'scanner'), async (req, res) => {
      try {
        const { currentPassword, newPassword } = req.body || {};
        if (typeof currentPassword !== 'string' || !isStrongPassword(newPassword)) {
          return res.status(400).json({
            error: 'New password >=12 chars with uppercase, lowercase, digit, and symbol chahiye',
          });
        }
        if (currentPassword === newPassword) {
          return res.status(400).json({ error: 'New password purane password se alag hona chahiye' });
        }

        const user = await User.findOne({ username: req.user.username });
        if (!user || !(await argon2.verify(user.passwordHash, currentPassword))) {
          return res.status(401).json({ error: 'Current password galat hai' });
        }

        const newHash = await argon2.hash(newPassword);
        await User.updateOne({ username: user.username }, { passwordHash: newHash });

        if (revokedTokens) {
          if (req.user.jti) revokedTokens.set(req.user.jti, true);
          revokedTokens.set(`user:${user.username}:revokedBefore`, Date.now());
        }
        return res.json({ ok: true, revoked: true });
      } catch (err) {
        console.error('Password change error:', err.message);
        return res.status(500).json({ error: 'Internal server error' });
      }
    });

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

module.exports = { createAuthRouter, isStrongPassword };
