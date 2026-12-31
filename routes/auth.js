const crypto = require('crypto');
const express = require('express');
const jwt = require('jsonwebtoken');
const argon2 = require('argon2');
const { rateLimit } = require('express-rate-limit');
const { verifyToken: verifyClerkJwt, createClerkClient } = require('@clerk/backend');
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

function sanitizeUsernameSeed(raw) {
  const cleaned = String(raw || '')
    .toLowerCase()
    .replace(/[^a-z0-9._-]/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 22);
  return cleaned.length >= 3 ? cleaned : `user_${crypto.randomBytes(3).toString('hex')}`;
}

async function resolveClerkIdentity(rawToken, customVerifier) {
  if (typeof customVerifier === 'function') {
    return customVerifier(rawToken);
  }
  const secretKey = process.env.CLERK_SECRET_KEY;
  if (!secretKey) {
    const err = new Error('Clerk backend authentication is not configured on this server');
    err.status = 503;
    throw err;
  }
  const jwtKey = process.env.CLERK_JWT_KEY
    ? process.env.CLERK_JWT_KEY.replace(/\\n/g, '\n')
    : undefined;
  const claims = await verifyClerkJwt(rawToken, {
    secretKey,
    ...(jwtKey ? { jwtKey } : {}),
  });
  const clerk = createClerkClient({ secretKey });
  const clerkUser = await clerk.users.getUser(claims.sub);
  const primaryEmailObj =
    clerkUser.emailAddresses?.find((e) => e.id === clerkUser.primaryEmailAddressId) ||
    clerkUser.emailAddresses?.[0];
  const email = primaryEmailObj?.emailAddress ? String(primaryEmailObj.emailAddress).trim().toLowerCase() : null;
  const emailVerified = primaryEmailObj?.verification?.status === 'verified';
  const fullName =
    [clerkUser.firstName, clerkUser.lastName].filter(Boolean).join(' ').trim() ||
    clerkUser.username ||
    (email ? email.split('@')[0] : 'Customer');

  return {
    clerkUserId: clerkUser.id,
    email,
    emailVerified,
    fullName,
    preferredUsername: clerkUser.username || (email ? email.split('@')[0] : `clerk_${claims.sub.slice(-6)}`),
  };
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
  verifyClerkSession,
}) {
  const router = express.Router();
  const loginLimit = rateLimit({ windowMs: 15 * 60 * 1000, limit: 30 });
  const encKey = vaultKey || secret;

  router.get('/auth/config', (_req, res) => {
    const pk = process.env.CLERK_PUBLISHABLE_KEY || process.env.VITE_CLERK_PUBLISHABLE_KEY || '';
    const skConfigured = Boolean(process.env.CLERK_SECRET_KEY || typeof verifyClerkSession === 'function');
    return res.json({
      clerkEnabled: Boolean(pk && skConfigured),
      clerkPublishableKey: pk && skConfigured ? pk : null,
      otpChannel: otpService?.getActiveChannel ? otpService.getActiveChannel() : 'demo-sandbox',
    });
  });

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

  if (otpService) {
    router.post('/auth/otp/login', loginLimit, async (req, res) => {
      try {
        const { email, otp } = req.body || {};
        const cleanEmail = String(email || '').trim().toLowerCase();
        if (!EMAIL_RE.test(cleanEmail) || !otp) {
          return res.status(400).json({ error: 'Valid email address and 6-digit OTP code are required' });
        }

        const check = await otpService.verifyOtp({
          identifier: cleanEmail,
          purpose: 'login',
          code: otp,
        });
        if (!check.ok) {
          return res.status(401).json({ error: check.reason });
        }

        const user = await User.findOne({ email: cleanEmail });
        if (!user) {
          return res.status(404).json({ error: 'No registered customer account found for this email' });
        }
        if (user.role === 'admin') {
          return res.status(403).json({ error: 'Administrator accounts must sign in via the Admin Portal with password & MFA' });
        }
        if (user.lockedUntil && new Date(user.lockedUntil).getTime() > Date.now()) {
          return res.status(423).json({ error: 'Account temporarily locked' });
        }

        await User.updateOne(
          { username: user.username },
          { failedLogins: 0, emailVerified: true, lastLoginAt: new Date(), $unset: { lockedUntil: 1 } }
        );
        if (presenceStore) {
          await presenceStore.touch(user.username, { role: user.role, fullName: user.fullName || user.username });
        }
        if (riskCache) riskCache.invalidatePrefix('admin:');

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
          email: user.email || cleanEmail,
          emailVerified: true,
          role: user.role,
          authProvider: 'email-otp',
          mfaEnabled: Boolean(user.mfaEnabled),
        });
      } catch (err) {
        console.error('OTP login error:', err.message);
        return res.status(500).json({ error: 'Internal server error' });
      }
    });
  }

  router.post('/auth/clerk/exchange', loginLimit, async (req, res) => {
    try {
      const headerToken = (req.headers.authorization || '').replace(/^Bearer\s+/i, '').trim();
      const clerkToken = String(req.body?.token || headerToken || '').trim();
      if (!clerkToken) {
        return res.status(400).json({ error: 'Clerk session token is required' });
      }

      const identity = await resolveClerkIdentity(clerkToken, verifyClerkSession);
      if (!identity?.email) {
        return res.status(400).json({ error: 'Clerk account must include a verified email address' });
      }

      let user = await User.findOne({ email: identity.email });
      if (user && user.role === 'admin') {
        return res.status(403).json({ error: 'Administrator accounts cannot sign in via customer SSO' });
      }

      if (!user) {
        let candidateUser = sanitizeUsernameSeed(identity.preferredUsername);
        if (await User.findOne({ username: candidateUser })) {
          candidateUser = `${candidateUser.slice(0, 20)}_${crypto.randomBytes(2).toString('hex')}`;
        }
        const randomPlaceholderHash = await argon2.hash(crypto.randomBytes(32).toString('hex'));
        user = await User.create({
          username: candidateUser,
          passwordHash: randomPlaceholderHash,
          role: 'user',
          fullName: identity.fullName,
          email: identity.email,
          emailVerified: Boolean(identity.emailVerified),
          mfaEnabled: false,
        });

        if (UserProfile && typeof UserProfile.upsert === 'function') {
          await UserProfile.upsert({
            username: candidateUser,
            fullName: identity.fullName,
            kycStatus: 'pending',
            accountVerified: false,
          });
        } else if (UserProfile && typeof UserProfile.create === 'function') {
          await UserProfile.create({
            username: candidateUser,
            fullName: identity.fullName,
            kycStatus: 'pending',
            accountVerified: false,
          });
        }
      } else {
        await User.updateOne(
          { username: user.username },
          {
            lastLoginAt: new Date(),
            emailVerified: Boolean(user.emailVerified || identity.emailVerified),
            ...(identity.fullName && !user.fullName ? { fullName: identity.fullName } : {}),
          }
        );
      }

      if (presenceStore) {
        await presenceStore.touch(user.username, {
          role: user.role,
          fullName: user.fullName || identity.fullName,
        });
      }
      if (riskCache) riskCache.invalidatePrefix('admin:');

      const jti = crypto.randomUUID();
      req.user = { username: user.username, role: user.role, jti };
      return res.json({
        token: jwt.sign(
          { username: user.username, role: user.role, jti },
          secret,
          { expiresIn: '1h', issuer: EXPECTED_ISSUER, audience: EXPECTED_AUDIENCE }
        ),
        username: user.username,
        fullName: user.fullName || identity.fullName,
        email: identity.email,
        emailVerified: Boolean(identity.emailVerified),
        role: user.role,
        authProvider: 'clerk',
        mfaEnabled: Boolean(user.mfaEnabled),
      });
    } catch (err) {
      console.error('Clerk exchange error:', err.message);
      return res.status(err.status || 401).json({ error: err.message || 'Clerk token verification failed' });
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
