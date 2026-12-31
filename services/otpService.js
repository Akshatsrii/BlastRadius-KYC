const crypto = require('crypto');
const nodemailer = require('nodemailer');

const MAX_OTP_ATTEMPTS = 5;

function hashOtp(code, secret) {
  return crypto.createHmac('sha256', String(secret)).update(String(code)).digest('hex');
}

function constantTimeMatch(a, b) {
  const bufA = Buffer.from(String(a));
  const bufB = Buffer.from(String(b));
  return bufA.length === bufB.length && crypto.timingSafeEqual(bufA, bufB);
}

function resolveSmtpConfig() {
  const user = process.env.SMTP_USER || process.env.GMAIL_USER || '';
  const pass = process.env.SMTP_PASS || process.env.GMAIL_APP_PASSWORD || '';
  if (!user || !pass) return null;

  const host = process.env.SMTP_HOST || 'smtp.gmail.com';
  const port = Number(process.env.SMTP_PORT) || 465;
  const secure = process.env.SMTP_SECURE !== undefined ? process.env.SMTP_SECURE === 'true' : port === 465;

  return {
    host,
    port,
    secure,
    auth: { user, pass },
    from: process.env.OTP_FROM_EMAIL || `BlastRadius KYC <${user}>`,
  };
}

function buildOtpEmailHtml(code, purpose) {
  const actionLabel = purpose === 'login' ? 'Sign In' : 'Account Verification';
  return `
    <div style="font-family:Inter,Segoe UI,Arial,sans-serif;max-width:480px;margin:24px auto;padding:24px;border:1px solid #e2e8f0;border-radius:14px;background:#ffffff;color:#0f172a">
      <div style="font-size:18px;font-weight:800;margin-bottom:8px">BlastRadius <span style="color:#f97316">KYC</span></div>
      <p style="margin:0 0 16px;font-size:14px;color:#475569">Use this one-time code to complete your <strong>${actionLabel}</strong>:</p>
      <div style="font-size:28px;font-weight:800;letter-spacing:6px;text-align:center;padding:14px;border-radius:10px;background:#fff7ed;border:1px solid #fed7aa;color:#c2410c;margin-bottom:16px">${code}</div>
      <p style="margin:0;font-size:12px;color:#64748b">Valid for 5 minutes. Never share this OTP with anyone. If you did not request this code, ignore this email.</p>
    </div>
  `.trim();
}

/**
 * OTP delivery service with salted HMAC-SHA256 verification stored in Redis/LRU.
 * Supports Nodemailer SMTP / Gmail App Password, Brevo API, Resend API, or dev sandbox preview.
 */
function createOtpService({ otpStore, secret, createTransport = nodemailer.createTransport } = {}) {
  let cachedTransporter = null;
  let cachedSmtpKey = '';

  function getActiveChannel() {
    if (resolveSmtpConfig()) return 'smtp-email';
    if (process.env.BREVO_API_KEY) return 'brevo-email';
    if (process.env.RESEND_API_KEY) return 'resend-email';
    return 'demo-sandbox';
  }

  function getSmtpTransporter(cfg) {
    const key = `${cfg.host}:${cfg.port}:${cfg.auth.user}:${cfg.auth.pass}`;
    if (!cachedTransporter || cachedSmtpKey !== key) {
      cachedTransporter = createTransport({
        host: cfg.host,
        port: cfg.port,
        secure: cfg.secure,
        auth: cfg.auth,
      });
      cachedSmtpKey = key;
    }
    return cachedTransporter;
  }

  async function issueOtp({ identifier, purpose = 'register' }) {
    const cleanId = String(identifier || '').trim().toLowerCase();
    if (!cleanId) {
      const err = new Error('A valid email address is required for OTP');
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

    const smtpCfg = resolveSmtpConfig();
    if (smtpCfg && cleanId.includes('@')) {
      const transporter = getSmtpTransporter(smtpCfg);
      await transporter.sendMail({
        from: smtpCfg.from,
        to: cleanId,
        subject: `BlastRadius KYC Verification Code: ${code}`,
        text: `Your 6-digit BlastRadius KYC verification code is ${code}. It expires in 5 minutes.`,
        html: buildOtpEmailHtml(code, purpose),
      });
      return { sent: true, channel: 'smtp-email', expiresInSec: 300 };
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
          subject: `BlastRadius KYC Verification Code: ${code}`,
          textContent: `Your 6-digit verification code is ${code}. It expires in 5 minutes.`,
          htmlContent: buildOtpEmailHtml(code, purpose),
        }),
      });
      if (!res.ok) {
        const errText = await res.text().catch(() => '');
        const err = new Error(`Brevo email delivery failed (${res.status}) ${errText}`.trim());
        err.status = 502;
        throw err;
      }
      return { sent: true, channel: 'brevo-email', expiresInSec: 300 };
    }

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
          subject: `BlastRadius KYC Verification Code: ${code}`,
          text: `Your 6-digit verification code is ${code}. It expires in 5 minutes.`,
          html: buildOtpEmailHtml(code, purpose),
        }),
      });
      if (!res.ok) {
        const errText = await res.text().catch(() => '');
        const err = new Error(`Resend email delivery failed (${res.status}) ${errText}`.trim());
        err.status = 502;
        throw err;
      }
      return { sent: true, channel: 'resend-email', expiresInSec: 300 };
    }

    // Zero-cost development fallback only when no SMTP / Brevo / Resend key is configured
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

  return { issueOtp, verifyOtp, getActiveChannel };
}

module.exports = { createOtpService };
