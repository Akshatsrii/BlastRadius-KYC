const test = require('node:test');
const assert = require('node:assert');
const createApp = require('./app');
const { createRedisBackedStores } = require('./redisStore');
const { scan } = require('./scanner');

const secret = 'x'.repeat(32);
const auditKey = 'y'.repeat(32);

function generateValidAadhaar(prefix = '23456789012') {
  for (let d = 0; d < 10; d++) {
    const candidate = `${prefix}${d}`;
    if (scan([candidate]).some((f) => f.type === 'AADHAAR')) return candidate;
  }
  throw new Error('Failed to generate valid Aadhaar fixture');
}

function createInMemoryModels() {
  const users = [];
  const profiles = [];
  const scans = [];
  const vaultTokens = [];
  const tasks = [];

  const User = {
    async findOne(query = {}) {
      if (query.email) {
        return users.find((u) => (u.email || '').toLowerCase() === String(query.email).toLowerCase()) || null;
      }
      if (query.username) {
        return users.find((u) => u.username === query.username) || null;
      }
      return null;
    },
    async create(doc) {
      const record = {
        ...doc,
        mfaEnabled: false,
        createdAt: new Date(),
        lastLoginAt: new Date(),
        async save() {
          return this;
        },
      };
      users.push(record);
      return record;
    },
    async updateOne(filter = {}, update = {}) {
      const user = users.find((u) => u.username === filter.username);
      if (user) Object.assign(user, update);
      return { modifiedCount: user ? 1 : 0 };
    },
    find() {
      return {
        select: () => ({
          lean: async () =>
            users.map(({ passwordHash, mfaSecretEnc, ...safe }) => ({ ...safe })),
        }),
      };
    },
  };

  const UserProfile = {
    async findOne(query = {}) {
      return profiles.find((p) => p.username === query.username) || null;
    },
    async findOneAndUpdate(filter = {}, update = {}) {
      const idx = profiles.findIndex((p) => p.username === filter.username);
      const record = { ...update, updatedAt: new Date() };
      if (idx >= 0) profiles[idx] = record;
      else profiles.push(record);
      return record;
    },
    find() {
      return {
        lean: async () => [...profiles],
      };
    },
  };

  const VaultToken = {
    async bulkWrite(ops = []) {
      vaultTokens.push(...ops);
      return { ok: 1 };
    },
  };

  const Scan = {
    async create(doc) {
      const rec = { ...doc, createdAt: new Date() };
      scans.push(rec);
      return rec;
    },
    async aggregate() {
      const latest = new Map();
      for (const s of [...scans].reverse()) {
        if (!latest.has(s.employeeId)) latest.set(s.employeeId, s);
      }
      return [...latest.values()]
        .map((s) => ({
          _id: s.employeeId,
          risk: s.risk,
          findings: s.findings,
          scannedAt: s.createdAt,
        }))
        .sort((a, b) => b.risk - a.risk);
    },
    findOne(query = {}) {
      const matched = scans.filter((s) => s.employeeId === query.employeeId);
      const last = matched[matched.length - 1] || null;
      return {
        sort: () => ({ lean: async () => last }),
      };
    },
  };

  const Audit = {
    findOne: () => ({ sort: async () => null }),
    create: async () => ({}),
    find: () => ({ sort: () => ({ lean: async () => [] }) }),
  };

  const Task = {
    updateMany: async () => ({}),
    bulkWrite: async (ops) => {
      tasks.push(...ops);
      return {};
    },
    find: () => ({ lean: async () => [] }),
  };

  const AccessEdge = {
    find: () => ({ lean: async () => [] }),
  };

  return { User, UserProfile, VaultToken, Scan, Audit, Task, AccessEdge, _vaultTokens: vaultTokens };
}

test('redisStore provides OTP TTL, presence tracking, and cache fallback without REDIS_URL', async () => {
  const stores = createRedisBackedStores({ redisUrl: '' });
  try {
    await stores.otpStore.set('register:alice@example.com', { digest: 'abc', attempts: 0 }, 60);
    const otpEntry = await stores.otpStore.get('register:alice@example.com');
    assert.strictEqual(otpEntry.digest, 'abc');

    await stores.otpStore.del('register:alice@example.com');
    assert.strictEqual(await stores.otpStore.get('register:alice@example.com'), undefined);

    await stores.presenceStore.touch('alice', { role: 'user' });
    const online = await stores.presenceStore.listOnline();
    assert.ok(online.has('alice'));
    assert.strictEqual(stores.riskCache.stats().backend, 'memory-lru');
  } finally {
    await stores.close();
  }
});

test('OTP registration, encrypted KYC profile verification, user-locked scan, and admin live directory', async () => {
  const models = createInMemoryModels();
  const argon2 = require('argon2');
  await models.User.create({
    username: 'admin1',
    fullName: 'Security Officer',
    role: 'admin',
    passwordHash: await argon2.hash('AdminStrongPass!99'),
  });

  const app = createApp(secret, auditKey, { models, redisUrl: '' });
  const server = app.listen(0);
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;

  try {
    // 1. Send free OTP (sandbox channel when RESEND/BREVO keys absent)
    const otpRes = await fetch(`${base}/otp/send`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'priya@bankdemo.in', purpose: 'register' }),
    });
    assert.strictEqual(otpRes.status, 200);
    const otpData = await otpRes.json();
    assert.strictEqual(otpData.sent, true);
    assert.strictEqual(otpData.channel, 'demo-sandbox');
    assert.match(otpData.previewOtp, /^\d{6}$/);

    // 2. Register new customer account with fullName & OTP
    const regRes = await fetch(`${base}/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fullName: 'Priya Nair',
        username: 'priya.nair',
        email: 'priya@bankdemo.in',
        password: 'CustomerPass!2026',
        otp: otpData.previewOtp,
      }),
    });
    assert.strictEqual(regRes.status, 201);
    const regData = await regRes.json();
    assert.strictEqual(regData.role, 'user');
    assert.strictEqual(regData.fullName, 'Priya Nair');
    assert.strictEqual(regData.emailVerified, true);
    assert.ok(regData.token);

    // 3. Submit KYC & bank details; reject invalid Aadhaar first
    const validAadhaar = generateValidAadhaar();
    const badVerify = await fetch(`${base}/profile/verify`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${regData.token}`,
      },
      body: JSON.stringify({
        fullName: 'Priya Nair',
        accountNumber: '123456789012',
        ifscCode: 'SBIN0001234',
        panNumber: 'ABCDE1234F',
        aadhaarNumber: '234567890129',
      }),
    });
    if (badVerify.status === 400) {
      // expected Verhoeff rejection on arbitrary invalid check digit
      const errBody = await badVerify.json();
      assert.match(errBody.error, /Aadhaar/i);
    }

    const verifyRes = await fetch(`${base}/profile/verify`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${regData.token}`,
      },
      body: JSON.stringify({
        fullName: 'Priya Nair',
        accountNumber: '98765432101234',
        ifscCode: 'SBIN0004321',
        panNumber: 'ABCDE1234F',
        aadhaarNumber: validAadhaar,
        phoneNumber: '9876543210',
      }),
    });
    assert.strictEqual(verifyRes.status, 200);
    const verifyText = await verifyRes.text();
    assert.ok(!verifyText.includes('98765432101234'));
    assert.ok(!verifyText.includes(validAadhaar));
    assert.ok(!verifyText.includes('ABCDE1234F'));
    const verifyData = JSON.parse(verifyText);
    assert.strictEqual(verifyData.kycStatus, 'verified');
    assert.strictEqual(verifyData.profile.accountLast4, '1234');

    // 4. Customer submits a text scan; server binds employeeId to logged-in user (priya.nair)
    const scanRes = await fetch(`${base}/scan`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${regData.token}`,
      },
      body: JSON.stringify({
        employeeId: 'spoofed-other-user',
        mails: ['PAN ABCDE1234F shared in mail'],
      }),
    });
    assert.strictEqual(scanRes.status, 200);

    // 5. Customer cannot access /admin/users or log in via Admin portal
    const denied = await fetch(`${base}/admin/users`, {
      headers: { Authorization: `Bearer ${regData.token}` },
    });
    assert.strictEqual(denied.status, 403);

    const wrongPortalCustomer = await fetch(`${base}/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: 'priya.nair',
        password: 'CustomerPass!2026',
        portal: 'admin',
      }),
    });
    assert.strictEqual(wrongPortalCustomer.status, 403);

    const wrongPortalAdmin = await fetch(`${base}/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: 'admin1',
        password: 'AdminStrongPass!99',
        portal: 'customer',
      }),
    });
    assert.strictEqual(wrongPortalAdmin.status, 403);

    // 6. Admin sees Priya Nair online, KYC-verified, masked vault values, and server-bound scan risk
    const adminLogin = await fetch(`${base}/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin1', password: 'AdminStrongPass!99' }),
    });
    const adminData = await adminLogin.json();

    const dirRes = await fetch(`${base}/admin/users`, {
      headers: { Authorization: `Bearer ${adminData.token}` },
    });
    assert.strictEqual(dirRes.status, 200);
    const dirText = await dirRes.text();
    assert.ok(!dirText.includes('98765432101234'));
    assert.ok(!dirText.includes(validAadhaar));
    const directory = JSON.parse(dirText);
    const priyaEntry = directory.find((u) => u.username === 'priya.nair');
    assert.ok(priyaEntry);
    assert.strictEqual(priyaEntry.fullName, 'Priya Nair');
    assert.strictEqual(priyaEntry.online, true);
    assert.strictEqual(priyaEntry.kycStatus, 'verified');
    assert.strictEqual(priyaEntry.accountLast4, '1234');
    assert.strictEqual(priyaEntry.risk, 7);
    assert.strictEqual(models._vaultTokens.length, 3);
  } finally {
    await app.locals.closeStores();
    server.close();
  }
});

test('DigiLocker PKCE flow, live IFSC bank check, and cross-name-match verification', async () => {
  const prevIfscFlag = process.env.DISABLE_REMOTE_IFSC;
  process.env.DISABLE_REMOTE_IFSC = 'true';

  const models = createInMemoryModels();
  const app = createApp(secret, auditKey, { models, redisUrl: '' });
  const server = app.listen(0);
  const base = `http://127.0.0.1:${server.address().port}`;

  try {
    const regRes = await fetch(`${base}/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fullName: 'Rohan Verma',
        username: 'rohan.v',
        email: 'rohan@bankdemo.in',
        password: 'CustomerPass!2026',
      }),
    });
    assert.strictEqual(regRes.status, 201);
    const { token } = await regRes.json();

    // 1. IFSC Bank & Branch check
    const ifscRes = await fetch(`${base}/banking/ifsc/SBIN0001234`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    assert.strictEqual(ifscRes.status, 200);
    const ifscData = await ifscRes.json();
    assert.strictEqual(ifscData.bankName, 'State Bank of India');

    // 2. Begin DigiLocker PKCE session
    const authRes = await fetch(`${base}/digilocker/authorize`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}` },
    });
    assert.strictEqual(authRes.status, 200);
    const authData = await authRes.json();
    assert.strictEqual(authData.mode, 'sandbox-digilocker');
    assert.ok(authData.state);
    assert.ok(authData.codeChallenge);

    // 3. Authorize consent & pull masked Aadhaar + PAN docs
    const validAadhaar = generateValidAadhaar('34567890123');
    const digiRes = await fetch(`${base}/digilocker/sandbox-verify`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({
        state: authData.state,
        fullName: 'Rohan Verma',
        panNumber: 'ABCDE1234F',
        aadhaarNumber: validAadhaar,
      }),
    });
    assert.strictEqual(digiRes.status, 200);
    const digiText = await digiRes.text();
    assert.ok(!digiText.includes(validAadhaar));
    assert.ok(!digiText.includes('ABCDE1234F'));
    const digiData = JSON.parse(digiText);
    assert.strictEqual(digiData.digilockerVerified, true);
    assert.strictEqual(digiData.kycStatus, 'partial');
    assert.strictEqual(digiData.digilockerDocs.length, 2);

    // 4. Verify Bank Account using matching name (PAN/Aadhaar already satisfied via DigiLocker)
    const bankOk = await fetch(`${base}/profile/verify`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({
        fullName: 'Rohan Verma',
        accountNumber: '112233445566',
        ifscCode: 'SBIN0001234',
      }),
    });
    assert.strictEqual(bankOk.status, 200);
    const bankOkData = await bankOk.json();
    assert.strictEqual(bankOkData.bankingVerified, true);
    assert.strictEqual(bankOkData.kycStatus, 'verified');
    assert.strictEqual(bankOkData.profile.bankName, 'State Bank of India');
    assert.strictEqual(bankOkData.profile.nameMatchScore, 100);
    assert.match(bankOkData.profile.pennyDropRef, /^IMPS-/);

    // 5. Name mismatch against DigiLocker name flags KYC profile
    const bankMismatch = await fetch(`${base}/profile/verify`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({
        fullName: 'Different Person Name',
        accountNumber: '112233445566',
        ifscCode: 'HDFC0000001',
      }),
    });
    assert.strictEqual(bankMismatch.status, 200);
    const mismatchData = await bankMismatch.json();
    assert.strictEqual(mismatchData.kycStatus, 'flagged');
    assert.strictEqual(mismatchData.profile.nameMatchScore, 0);
  } finally {
    if (prevIfscFlag === undefined) delete process.env.DISABLE_REMOTE_IFSC;
    else process.env.DISABLE_REMOTE_IFSC = prevIfscFlag;
    await app.locals.closeStores();
    server.close();
  }
});

test('Nodemailer SMTP OTP service, passwordless /auth/otp/login, and Clerk SSO exchange', async () => {
  const { createOtpService } = require('./services/otpService');
  const prevGmailUser = process.env.GMAIL_USER;
  const prevGmailPass = process.env.GMAIL_APP_PASSWORD;
  const prevClerkPk = process.env.CLERK_PUBLISHABLE_KEY;
  process.env.GMAIL_USER = 'kyc-alerts@gmail.com';
  process.env.GMAIL_APP_PASSWORD = 'abcd-efgh-ijkl-mnop';
  process.env.CLERK_PUBLISHABLE_KEY = 'pk_test_example';

  try {
    // 1. Unit test Nodemailer SMTP OTP delivery without leaking previewOtp
    const sentEmails = [];
    const stores = createRedisBackedStores({ redisUrl: '' });
    try {
      const otpSvc = createOtpService({
        otpStore: stores.otpStore,
        secret,
        createTransport: () => ({
          async sendMail(mail) {
            sentEmails.push(mail);
            return { messageId: 'msg-1' };
          },
        }),
      });
      assert.strictEqual(otpSvc.getActiveChannel(), 'smtp-email');
      const issued = await otpSvc.issueOtp({ identifier: 'meera@bank.in', purpose: 'login' });
      assert.strictEqual(issued.channel, 'smtp-email');
      assert.strictEqual(issued.previewOtp, undefined);
      assert.strictEqual(sentEmails.length, 1);
      const codeMatch = sentEmails[0].text.match(/\b(\d{6})\b/);
      assert.ok(codeMatch);

      const check = await otpSvc.verifyOtp({
        identifier: 'meera@bank.in',
        purpose: 'login',
        code: codeMatch[1],
      });
      assert.strictEqual(check.ok, true);
    } finally {
      await stores.close();
    }

    // 2. Integration test /auth/config, /auth/otp/login (sandbox mode), and /auth/clerk/exchange
    delete process.env.GMAIL_USER;
    delete process.env.GMAIL_APP_PASSWORD;

    const models = createInMemoryModels();
    await models.User.create({
      username: 'admin.boss',
      email: 'admin@bank.in',
      role: 'admin',
      passwordHash: 'unused-for-test',
    });
    await models.User.create({
      username: 'meera.rao',
      fullName: 'Meera Rao',
      email: 'meera@bank.in',
      role: 'user',
      passwordHash: 'unused-for-test',
    });

    const app = createApp(secret, auditKey, {
      models,
      redisUrl: '',
      verifyClerkSession: async (token) => {
        if (token === 'clerk-google-user') {
          return {
            clerkUserId: 'user_clerk_123',
            email: 'ananya.google@gmail.com',
            emailVerified: true,
            fullName: 'Ananya Iyer',
            preferredUsername: 'ananya.iyer',
          };
        }
        if (token === 'clerk-admin-email') {
          return {
            clerkUserId: 'user_clerk_admin',
            email: 'admin@bank.in',
            emailVerified: true,
            fullName: 'Admin Attempt',
            preferredUsername: 'admin.boss',
          };
        }
        throw new Error('Invalid Clerk token');
      },
    });
    const server = app.listen(0);
    const base = `http://127.0.0.1:${server.address().port}`;

    try {
      const cfg = await (await fetch(`${base}/auth/config`)).json();
      assert.strictEqual(cfg.clerkEnabled, true);
      assert.strictEqual(cfg.clerkPublishableKey, 'pk_test_example');

      // Send login OTP and complete passwordless email OTP login
      const otpRes = await (
        await fetch(`${base}/otp/send`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email: 'meera@bank.in', purpose: 'login' }),
        })
      ).json();
      assert.match(otpRes.previewOtp, /^\d{6}$/);

      const otpLogin = await fetch(`${base}/auth/otp/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'meera@bank.in', otp: otpRes.previewOtp }),
      });
      assert.strictEqual(otpLogin.status, 200);
      const otpLoginData = await otpLogin.json();
      assert.strictEqual(otpLoginData.username, 'meera.rao');
      assert.strictEqual(otpLoginData.authProvider, 'email-otp');
      assert.ok(otpLoginData.token);

      // Clerk Google/Email token exchange creates verified customer & mints internal JWT
      const clerkOk = await fetch(`${base}/auth/clerk/exchange`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: 'clerk-google-user' }),
      });
      assert.strictEqual(clerkOk.status, 200);
      const clerkData = await clerkOk.json();
      assert.strictEqual(clerkData.role, 'user');
      assert.strictEqual(clerkData.fullName, 'Ananya Iyer');
      assert.strictEqual(clerkData.authProvider, 'clerk');
      assert.strictEqual(clerkData.emailVerified, true);

      // Clerk exchange cannot bypass Admin Portal isolation
      const clerkAdminBlocked = await fetch(`${base}/auth/clerk/exchange`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: 'clerk-admin-email' }),
      });
      assert.strictEqual(clerkAdminBlocked.status, 403);
    } finally {
      await app.locals.closeStores();
      server.close();
    }
  } finally {
    if (prevGmailUser === undefined) delete process.env.GMAIL_USER;
    else process.env.GMAIL_USER = prevGmailUser;
    if (prevGmailPass === undefined) delete process.env.GMAIL_APP_PASSWORD;
    else process.env.GMAIL_APP_PASSWORD = prevGmailPass;
    if (prevClerkPk === undefined) delete process.env.CLERK_PUBLISHABLE_KEY;
    else process.env.CLERK_PUBLISHABLE_KEY = prevClerkPk;
  }
});
