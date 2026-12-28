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
const USERNAME_RE = /^[a-zA-Z0-9._-]{3,32}$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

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

function createAuthRouter({
  User,
  UserProfile,
  secret,
  allow,
  revokedTokens,
  otpService,
  presenceStore,
  riskCache,
  vaultKey,
}) {
  const router = express.Router();
  const loginLimit = rateLimit({ windowMs: 15 * 60 * 1000, limit: 30 });
  const encKey = vaultKey || secret;

  if (otpService) {
    router.post('/otp/send', loginLimit, async (req, res) => {
      try {
        const { email, purpose } = req.body || {};
        if (typeof email !== 'string' || !EMAIL_RE.test(email.trim())) {
          return res.status(400).json({ error: 'Valid email address is required' });
        }
        const safePurpose = purpose === 'login' ? 'login' : 'register';
        const result = await otpService.issueOtp({ identifier: email.trim(), purpose: safePurpose });
        return res.json(result);
      } catch (err) {
        console.error('OTP send error:', err.message);
        return res.status(err.status || 500).json({ error: err.message || 'Internal server error' });
      }
    });
  }

  router.post('/register', loginLimit, async (req, res) => {
    try {
      const { fullName, username, email, password, otp } = req.body || {};
      const cleanName = String(fullName || '').trim();
      const cleanUser = String(username || '').trim();
      const cleanEmail = String(email || '').trim().toLowerCase();

      if (cleanName.length < 2 || cleanName.length > 80) {
        return res.status(400).json({ error: 'Full name must be between 2 and 80 characters' });
      }
      if (!USERNAME_RE.test(cleanUser)) {
        return res.status(400).json({ error: 'Username must be 3 to 32 alphanumeric, dot, dash, or underscore characters' });
      }
      if (!EMAIL_RE.test(cleanEmail)) {
        return res.status(400).json({ error: 'Valid email address is required' });
      }
      if (!isStrongPassword(password)) {
        return res.status(400).json({
          error: 'Password must be at least 12 characters with uppercase, lowercase, digit, and symbol',
        });
      }

      if (otpService && (otp || process.env.REQUIRE_SIGNUP_OTP === 'true')) {
        const check = await otpService.verifyOtp({ identifier: cleanEmail, purpose: 'register', code: otp });
        if (!check.ok) {
          return res.status(400).json({ error: check.reason });
        }
      }

      const existing = await User.findOne({ username: cleanUser });
      if (existing) {
        return res.status(409).json({ error: 'Username is already registered' });
      }

      const passwordHash = await argon2.hash(password);
      const emailVerified = Boolean(otp && otpService);
      const created = await User.create({
        username: cleanUser,
        passwordHash,
        role: 'user',
        fullName: cleanName,
        email: cleanEmail,
        emailVerified,
        mfaEnabled: false,
      });

      if (UserProfile && typeof UserProfile.upsert === 'function') {
        await UserProfile.upsert({
          username: cleanUser,
          fullName: cleanName,
          kycStatus: 'pending',
          accountVerified: false,
        });
      } else if (UserProfile && typeof UserProfile.create === 'function') {
        await UserProfile.create({
          username: cleanUser,
          fullName: cleanName,
          kycStatus: 'pending',
          accountVerified: false,
        });
      }

      if (presenceStore) {
        await presenceStore.touch(cleanUser, { role: 'user', fullName: cleanName });
      }
      if (riskCache) {
        riskCache.invalidatePrefix('admin:');
      }

      const jti = crypto.randomUUID();
      req.user = { username: created.username, role: 'user', jti };
      return res.status(201).json({
        token: jwt.sign(
          { username: created.username, role: 'user', jti },
          secret,
          { expiresIn: '1h', issuer: EXPECTED_ISSUER, audience: EXPECTED_AUDIENCE }
        ),
        username: created.username,
        fullName: cleanName,
        email: cleanEmail,
        emailVerified,
        role: 'user',
        mfaEnabled: false,
      });
    } catch (err) {
      if (err.code === 11000) {
        return res.status(409).json({ error: 'Username or email is already registered' });
      }
      console.error('Register error:', err.message);
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  router.post('/login', loginLimit, async (req, res) => {
    try {
      const { username, password, otp, portal } = req.body || {};
      if (typeof username !== 'string' || typeof password !== 'string') {
        return res.status(400).json({ error: 'Username and password are required' });
      }
      const user = await User.findOne({ username: username.trim() });
      if (!user) {
        await argon2.verify(await DUMMY_HASH_PROMISE, password).catch(() => false);
        return res.status(401).json({ error: 'Invalid credentials' });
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
        return res.status(401).json({ error: 'Invalid credentials' });
      }

      if (portal === 'admin' && user.role !== 'admin') {
        return res.status(403).json({ error: 'Access denied: Security Administrator role is required' });
      }
      if (portal === 'customer' && user.role === 'admin') {
        return res.status(403).json({ error: 'Administrator accounts must sign in through the Security Admin Portal' });
      }

      if (user.mfaEnabled) {
        if (!otp) {
          return res.status(401).json({ error: 'MFA verification code required', mfaRequired: true });
        }
        const mfaSecret = decryptField(user.mfaSecretEnc, encKey);
        if (!verifyTotp(mfaSecret, otp)) {
          return res.status(401).json({ error: 'Invalid MFA verification code', mfaRequired: true });
        }
      }

      const now = new Date();
      await User.updateOne(
        { username: user.username },
        { failedLogins: 0, lastLoginAt: now, $unset: { lockedUntil: 1 } }
      );
      if (presenceStore) {
        await presenceStore.touch(user.username, { role: user.role, fullName: user.fullName || user.username });
      }
      if (riskCache) {
        riskCache.invalidatePrefix('admin:');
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
        fullName: user.fullName || user.username,
        email: user.email || null,
        role: user.role,
        mfaEnabled: Boolean(user.mfaEnabled),
      });
    } catch (err) {
      console.error('Login error:', err.message);
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  if (allow) {
    router.get('/session', allow('admin', 'user', 'scanner'), async (req, res) => {
      try {
        const user = await User.findOne({ username: req.user.username });
        if (presenceStore) {
          await presenceStore.touch(req.user.username, { role: req.user.role });
        }
        return res.json({
          username: req.user.username,
          fullName: user?.fullName || req.user.username,
          email: user?.email || null,
          role: req.user.role,
          mfaEnabled: Boolean(user?.mfaEnabled),
          expiresAt: req.user.exp ? new Date(req.user.exp * 1000).toISOString() : null,
        });
      } catch (err) {
        console.error('Session error:', err.message);
        return res.status(500).json({ error: 'Internal server error' });
      }
    });

    router.post('/password/change', allow('admin', 'user', 'scanner'), async (req, res) => {
      try {
        const { currentPassword, newPassword } = req.body || {};
        if (typeof currentPassword !== 'string' || !isStrongPassword(newPassword)) {
          return res.status(400).json({
            error: 'New password must be >=12 chars with uppercase, lowercase, digit, and symbol',
          });
        }
        if (currentPassword === newPassword) {
          return res.status(400).json({ error: 'New password must differ from current password' });
        }

        const user = await User.findOne({ username: req.user.username });
        if (!user || !(await argon2.verify(user.passwordHash, currentPassword))) {
          return res.status(401).json({ error: 'Current password is incorrect' });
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
      router.post('/logout', allow('admin', 'user', 'scanner'), (req, res) => {
        if (req.user?.jti) {
          revokedTokens.set(req.user.jti, true);
        }
        return res.json({ ok: true, revoked: Boolean(req.user?.jti) });
      });
    }

    router.post('/mfa/setup', allow('admin', 'user', 'scanner'), async (req, res) => {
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

    router.post('/mfa/verify', allow('admin', 'user', 'scanner'), async (req, res) => {
      try {
        const { otp } = req.body || {};
        const user = await User.findOne({ username: req.user.username });
        if (!user || !user.mfaSecretEnc) {
          return res.status(400).json({ error: 'Initialize /mfa/setup before verifying OTP' });
        }
        const mfaSecret = decryptField(user.mfaSecretEnc, encKey);
        if (!verifyTotp(mfaSecret, otp)) {
          return res.status(401).json({ error: 'Invalid MFA verification code' });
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
