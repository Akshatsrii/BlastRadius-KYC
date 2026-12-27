const crypto = require('crypto');

const MAX_OTP_ATTEMPTS = 5;

function hashOtp(code, secret) {
  return crypto.createHmac('sha256', String(secret)).update(String(code)).digest('hex');
}

function constantTimeMatch(a, b) {
  const bufA = Buffer.from(String(a));
  const bufB = Buffer.from(String(b));
  return bufA.length === bufB.length && crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Free OTP delivery service using Redis-backed salted HMAC storage.
 * Supports Resend (3,000 free/mo), Brevo (300 free/day), or built-in Dev Preview mode.
 */
function createOtpService({ otpStore, secret }) {
  async function issueOtp({ identifier, purpose = 'register' }) {
    const cleanId = String(identifier || '').trim().toLowerCase();
    if (!cleanId) {
      const err = new Error('A valid email or username is required for OTP');
      err.status = 400;
      throw err;
    }

    const code = String(crypto.randomInt(100000, 1000000));
    const key = `${purpose}:${cleanId}`;
    await otpStore.set(
      key,
      { hash: hashOtp(code, secret), attempts: 0, issuedAt: new Date().toISOString() },
      300
    );

    if (process.env.RESEND_API_KEY && cleanId.includes('@')) {
      const res = await fetch('https://api.resend.com/emails', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${process.env.RESEND_API_KEY}`,
        },
        body: JSON.stringify({
          from: process.env.OTP_FROM_EMAIL || 'BlastRadius KYC <onboarding@resend.dev>',
          to: [cleanId],
          subject: 'Your BlastRadius KYC Verification Code',
          text: `Your 6-digit verification code is ${code}. It expires in 5 minutes.`,
        }),
      });
      if (!res.ok) {
        throw new Error(`Resend email delivery failed (${res.status})`);
      }
      return { sent: true, channel: 'resend-email', expiresInSec: 300 };
    }

    if (process.env.BREVO_API_KEY && cleanId.includes('@')) {
      const res = await fetch('https://api.brevo.com/v3/smtp/email', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'api-key': process.env.BREVO_API_KEY,
        },
        body: JSON.stringify({
          sender: { name: 'BlastRadius KYC', email: process.env.OTP_FROM_EMAIL || 'noreply@blastradius.local' },
          to: [{ email: cleanId }],
          subject: 'Your BlastRadius KYC Verification Code',
          textContent: `Your 6-digit verification code is ${code}. It expires in 5 minutes.`,
        }),
      });
      if (!res.ok) {
        throw new Error(`Brevo email delivery failed (${res.status})`);
      }
      return { sent: true, channel: 'brevo-email', expiresInSec: 300 };
    }

    // Zero-cost development/demo fallback when no external email key is set
    return {
      sent: true,
      channel: 'demo-sandbox',
      expiresInSec: 300,
      previewOtp: code,
    };
  }

  async function verifyOtp({ identifier, purpose = 'register', code }) {
    const cleanId = String(identifier || '').trim().toLowerCase();
    const key = `${purpose}:${cleanId}`;
    const record = await otpStore.get(key);
    if (!record) return { ok: false, reason: 'OTP expired or not requested' };

    if ((record.attempts || 0) >= MAX_OTP_ATTEMPTS) {
      await otpStore.del(key);
      return { ok: false, reason: 'Maximum OTP attempts exceeded' };
    }

    const candidateHash = hashOtp(String(code || '').trim(), secret);
    if (!constantTimeMatch(record.hash, candidateHash)) {
      await otpStore.set(key, { ...record, attempts: (record.attempts || 0) + 1 }, 300);
      return { ok: false, reason: 'Invalid verification OTP code' };
    }

    await otpStore.del(key);
    return { ok: true };
  }

  return { issueOtp, verifyOtp };
}

module.exports = { createOtpService };
