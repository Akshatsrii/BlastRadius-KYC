require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const { MetricsCollector } = require('../../metrics');
const { createRoleGuard } = require('../../middleware/auth');
const {
  securityAndTelemetry,
  guardJsonAndPrototype,
  createExpensiveLimiter,
  createScanLimiter,
} = require('../../middleware/security');
const { createRedisBackedStores } = require('../../redisStore');
const { createOtpService } = require('../../services/otpService');
const { createDigilockerService } = require('../../services/digilockerService');
const { createAuthRouter } = require('../../routes/auth');
const { createProfileRouter } = require('../../routes/profile');
const { createDigilockerRouter } = require('../../routes/digilocker');
const { signServiceRequest } = require('../../packages/shared/serviceAuth');
const { CircuitBreaker } = require('../../packages/shared/circuitBreaker');
const DefaultUser = require('../../models/User');
const DefaultUserProfile = require('../../models/UserProfile');
const DefaultVaultToken = require('../../models/VaultToken');
const { createPgPool } = require('../../db/pgPool');
const { createPgModels } = require('../../db/pgRepositories');
const { runMigrations } = require('../../db/migrate');

function buildInternalUrl(baseUrl, internalPath) {
  const normalizedBase = String(baseUrl || '').endsWith('/') ? String(baseUrl) : `${baseUrl}/`;
  return new URL(String(internalPath || '').replace(/^\//, ''), normalizedBase);
}

function createGatewayApp({
  secret,
  serviceSecret,
  vaultKey,
  User = DefaultUser,
  UserProfile = DefaultUserProfile,
  VaultToken = DefaultVaultToken,
  scannerUrl,
  aiRagUrl,
  auditUrl,
  redisUrl = process.env.REDIS_URL || '',
  verifyClerkSession,
} = {}) {
  if (!secret || secret.length < 32) throw new Error('JWT_SECRET must be at least 32 characters');
  if (!serviceSecret || serviceSecret.length < 32) {
    throw new Error('SERVICE_HMAC_SECRET must be at least 32 characters');
  }

  const getScannerUrl = () => scannerUrl || process.env.SCANNER_SVC_URL || 'http://127.0.0.1:3001';
  const getAiRagUrl = () => aiRagUrl || process.env.AI_RAG_SVC_URL || 'http://127.0.0.1:3002';
  const getAuditUrl = () => auditUrl || process.env.AUDIT_SVC_URL || 'http://127.0.0.1:3003';

  const app = express();
  app.disable('x-powered-by');
  const effectiveVaultKey = vaultKey || secret;
  const { riskCache, revokedTokens, otpStore, presenceStore, close: closeRedis } = createRedisBackedStores({
    redisUrl,
  });
  const otpService = createOtpService({ otpStore, secret: effectiveVaultKey });
  const digilockerService = createDigilockerService({ otpStore, secret: effectiveVaultKey });
  const metrics = new MetricsCollector({ windowSize: 1000 });
  const allow = createRoleGuard(secret, revokedTokens);
  const expensiveLimiter = createExpensiveLimiter();
  const scanLimiter = createScanLimiter();

  const breakers = {
    scanner: new CircuitBreaker({ name: 'scanner-svc', failureThreshold: 3, cooldownMs: 10_000 }),
    aiRag: new CircuitBreaker({ name: 'ai-rag-svc', failureThreshold: 3, cooldownMs: 10_000 }),
    audit: new CircuitBreaker({ name: 'audit-svc', failureThreshold: 5, cooldownMs: 10_000 }),
  };

  async function forward(breaker, resolveBaseUrl, method, internalPath, bodyObj, extraHeaders = {}) {
    return breaker.exec(async () => {
      const targetUrl = buildInternalUrl(resolveBaseUrl(), internalPath);
      const signedPath = `${targetUrl.pathname}${targetUrl.search}`;
      const bodyString = bodyObj !== undefined ? JSON.stringify(bodyObj) : '';
      const hmacHeaders = signServiceRequest({
        serviceId: 'gateway',
        secret: serviceSecret,
        method,
        path: signedPath,
        bodyString,
      });

      const res = await fetch(targetUrl, {
        method,
        headers: {
          ...(bodyObj !== undefined && { 'Content-Type': 'application/json' }),
          ...hmacHeaders,
          ...extraHeaders,
        },
        ...(bodyObj !== undefined && { body: bodyString }),
      });

      const contentType = res.headers.get('content-type') || '';
      const payload = contentType.includes('application/json') ? await res.json() : await res.text();
      if (res.status >= 500) {
        const err = new Error(typeof payload === 'string' ? payload : payload?.error || 'Upstream 5xx');
        err.status = res.status;
        throw err;
      }
      return {
        status: res.status,
        contentType,
        cacheHeader: res.headers.get('x-cache'),
        disposition: res.headers.get('content-disposition'),
        payload,
      };
    });
  }

  function proxyHandler(breakerKey, resolveBaseUrl, method, pathBuilder, bodyBuilder) {
    return async (req, res) => {
      try {
        const internalPath = pathBuilder(req);
        const bodyObj = bodyBuilder ? bodyBuilder(req) : req.method === 'GET' ? undefined : req.body;
        const out = await forward(breakers[breakerKey], resolveBaseUrl, method, internalPath, bodyObj);
        if (out.cacheHeader) res.setHeader('X-Cache', out.cacheHeader);
        if (out.disposition) res.setHeader('Content-Disposition', out.disposition);
        if (out.contentType.includes('text/csv')) {
          res.setHeader('Content-Type', out.contentType);
          return res.status(out.status).send(out.payload);
        }
        return res.status(out.status).json(out.payload);
      } catch (err) {
        return res.status(err.status || 503).json({ error: err.message });
      }
    };
  }

  app.use(express.json({ limit: '4mb' }));
  app.use((req, _res, next) => {
    if (req.url === '/api') req.url = '/';
    else if (req.url.startsWith('/api/')) req.url = req.url.slice(4);
    next();
  });
  app.use(securityAndTelemetry(metrics));
  app.use(guardJsonAndPrototype());

  // Best-effort zero-trust audit forwarding on response finish
  app.use((req, res, next) => {
    const action = `${req.method} ${req.path}`;
    res.on('finish', () => {
      forward(breakers.audit, getAuditUrl, 'POST', '/internal/audit/record', {
        username: req.user?.username || 'unknown',
        action,
        status: res.statusCode,
      }).catch(() => {});
    });
    next();
  });

  app.get('/health', (_req, res) => {
    res.json({
      ok: true,
      service: 'gateway',
      database: process.env.DATABASE_URL ? 'neon-postgres' : 'mongodb',
      cache: riskCache.stats(),
      circuits: {
        scanner: breakers.scanner.stats(),
        aiRag: breakers.aiRag.stats(),
        audit: breakers.audit.stats(),
      },
    });
  });

  app.get('/metrics', allow('admin'), (_req, res) =>
    res.json(metrics.snapshot({ cacheStats: riskCache.stats() }))
  );
  app.get('/metrics/prometheus', allow('admin'), (_req, res) => {
    res.setHeader('Content-Type', 'text/plain; version=0.0.4; charset=utf-8');
    res.send(metrics.toPrometheus({ cacheStats: riskCache.stats() }));
  });

  app.use(
    createAuthRouter({
      User,
      UserProfile,
      secret,
      allow,
      revokedTokens,
      otpService,
      presenceStore,
      riskCache,
      vaultKey: effectiveVaultKey,
      verifyClerkSession,
    })
  );

  app.use(
    createProfileRouter({
      allow,
      User,
      UserProfile,
      VaultToken,
      riskCache,
      presenceStore,
      vaultKey: effectiveVaultKey,
    })
  );

  app.use(
    createDigilockerRouter({
      allow,
      digilockerService,
      User,
      UserProfile,
      VaultToken,
      riskCache,
      presenceStore,
      vaultKey: effectiveVaultKey,
    })
  );

  app.get('/admin/users', allow('admin'), async (_req, res) => {
    try {
      const onlineSet = await presenceStore.listOnline();
      let users = [];
      let profiles = [];
      if (UserProfile && typeof UserProfile.listDirectory === 'function') {
        const dir = await UserProfile.listDirectory();
        return res.json(dir.map((u) => ({ ...u, online: onlineSet.has(u.username) })));
      }
      if (User && typeof User.find === 'function') {
        users = await User.find().select('-passwordHash -mfaSecretEnc').lean();
      }
      if (UserProfile && typeof UserProfile.find === 'function') {
        profiles = await UserProfile.find().lean();
      }
      let riskRows = [];
      try {
        const riskOut = await forward(breakers.scanner, getScannerUrl, 'GET', '/internal/risk');
        if (Array.isArray(riskOut.payload)) riskRows = riskOut.payload;
      } catch {
        riskRows = [];
      }
      const profileMap = new Map(profiles.map((p) => [p.username, p]));
      const riskMap = new Map(riskRows.map((r) => [r._id, r]));
      return res.json(
        users.map((u) => {
          const p = profileMap.get(u.username);
          const s = riskMap.get(u.username);
          return {
            username: u.username,
            fullName: p?.fullName || u.fullName || u.username,
            email: u.email || null,
            role: u.role,
            online: onlineSet.has(u.username),
            emailVerified: Boolean(u.emailVerified),
            mfaEnabled: Boolean(u.mfaEnabled),
            lastLoginAt: u.lastLoginAt || null,
            createdAt: u.createdAt || null,
            kycStatus: p?.kycStatus || 'pending',
            accountVerified: Boolean(p?.accountVerified),
            bankingVerified: Boolean(p?.bankingVerified),
            bankName: p?.bankName || null,
            branchName: p?.branchName || null,
            pennyDropRef: p?.pennyDropRef || null,
            nameMatchScore: p?.nameMatchScore ?? null,
            digilockerVerified: Boolean(p?.digilockerVerified),
            digilockerName: p?.digilockerName || null,
            digilockerDocs: Array.isArray(p?.digilockerDocs) ? p.digilockerDocs : [],
            accountLast4: p?.accountLast4 || null,
            ifscMasked: p?.ifscMasked || null,
            panMasked: p?.panMasked || null,
            aadhaarMasked: p?.aadhaarMasked || null,
            phoneMasked: p?.phoneMasked || null,
            risk: s?.risk ?? 0,
            findings: s?.findings || [],
            scannedAt: s?.scannedAt || null,
          };
        })
      );
    } catch (err) {
      return res.status(500).json({ error: err.message });
    }
  });

  const bindScanBody = (req) => {
    presenceStore.touch(req.user.username, { role: req.user.role }).catch(() => {});
    if (req.user.role === 'user') {
      return { ...(req.body || {}), employeeId: req.user.username };
    }
    return req.body;
  };

  // Scanner Service routes
  app.post('/scan', allow('user', 'scanner'), scanLimiter, proxyHandler('scanner', getScannerUrl, 'POST', () => '/internal/scan', bindScanBody));
  app.post('/scan/async', allow('user', 'scanner'), scanLimiter, proxyHandler('scanner', getScannerUrl, 'POST', () => '/internal/scan/async', bindScanBody));
  app.post('/scan/image', allow('user', 'scanner'), expensiveLimiter, proxyHandler('scanner', getScannerUrl, 'POST', () => '/internal/scan/image', bindScanBody));
  app.post('/scan/redact', allow('user', 'scanner', 'admin'), scanLimiter, proxyHandler('scanner', getScannerUrl, 'POST', () => '/internal/scan/redact'));
  app.get('/jobs/:id', allow('user', 'scanner', 'admin'), proxyHandler('scanner', getScannerUrl, 'GET', (req) => `/internal/jobs/${encodeURIComponent(req.params.id)}`));
  app.get('/risk', allow('admin'), proxyHandler('scanner', getScannerUrl, 'GET', () => '/internal/risk'));
  app.get('/risk/:employeeId/history', allow('admin'), proxyHandler('scanner', getScannerUrl, 'GET', (req) => `/internal/risk/${encodeURIComponent(req.params.employeeId)}/history`));
  app.get('/tasks', allow('admin'), proxyHandler('scanner', getScannerUrl, 'GET', (req) => `/internal/tasks?status=${encodeURIComponent(req.query.status || 'pending')}`));
  app.post(
    '/tasks/:id/approve',
    allow('admin'),
    proxyHandler('scanner', getScannerUrl, 'POST', (req) => `/internal/tasks/${encodeURIComponent(req.params.id)}/approve`, (req) => ({
      approvedBy: req.user.username,
    }))
  );
  app.post(
    '/tasks/:id/co-approve',
    allow('admin'),
    proxyHandler('scanner', getScannerUrl, 'POST', (req) => `/internal/tasks/${encodeURIComponent(req.params.id)}/co-approve`, (req) => ({
      approvedBy: req.user.username,
    }))
  );
  app.post(
    '/tasks/:id/reject',
    allow('admin'),
    proxyHandler('scanner', getScannerUrl, 'POST', (req) => `/internal/tasks/${encodeURIComponent(req.params.id)}/reject`, (req) => ({
      approvedBy: req.user.username,
      reason: req.body?.reason,
    }))
  );
  app.get('/compliance/posture', allow('admin'), async (_req, res) => {
    try {
      let chainIntact = true;
      try {
        const auditOut = await forward(breakers.audit, getAuditUrl, 'GET', '/internal/audit/verify');
        chainIntact = auditOut.payload?.firstBadIndex === -1;
      } catch {
        chainIntact = false;
      }
      const out = await forward(breakers.scanner, getScannerUrl, 'GET', `/internal/compliance/posture?chainIntact=${chainIntact}`);
      return res.status(out.status).json(out.payload);
    } catch (err) {
      return res.status(err.status || 503).json({ error: err.message });
    }
  });
  app.get('/vault/:employeeId', allow('admin'), proxyHandler('scanner', getScannerUrl, 'GET', (req) => `/internal/vault/${encodeURIComponent(req.params.employeeId)}`));

  // AI & RAG Service routes
  app.post('/rag/query', allow('admin', 'user', 'scanner'), proxyHandler('aiRag', getAiRagUrl, 'POST', () => '/internal/rag/query'));
  app.get('/blast-radius/:employeeId', allow('admin'), proxyHandler('aiRag', getAiRagUrl, 'GET', (req) => `/internal/blast-radius/${encodeURIComponent(req.params.employeeId)}`));
  app.post('/blast-radius/:employeeId/simulate', allow('admin'), proxyHandler('aiRag', getAiRagUrl, 'POST', (req) => `/internal/blast-radius/${encodeURIComponent(req.params.employeeId)}/simulate`));
  app.post('/graph/edges', allow('admin'), proxyHandler('aiRag', getAiRagUrl, 'POST', () => '/internal/graph/edges'));
  app.delete('/graph/edges', allow('admin'), proxyHandler('aiRag', getAiRagUrl, 'DELETE', () => '/internal/graph/edges'));
  app.post('/tasks/:id/draft', allow('admin'), expensiveLimiter, proxyHandler('aiRag', getAiRagUrl, 'POST', (req) => `/internal/tasks/${encodeURIComponent(req.params.id)}/draft`));
  app.post('/agent/triage', allow('admin'), expensiveLimiter, proxyHandler('aiRag', getAiRagUrl, 'POST', () => '/internal/agent/triage'));

  // Audit Ledger Service routes
  app.get('/audit/verify', allow('admin'), proxyHandler('audit', getAuditUrl, 'GET', () => '/internal/audit/verify'));
  app.get('/audit/proof', allow('admin'), proxyHandler('audit', getAuditUrl, 'GET', () => '/internal/audit/proof'));
  app.get('/audit/logs', allow('admin'), proxyHandler('audit', getAuditUrl, 'GET', (req) => `/internal/audit/logs?limit=${encodeURIComponent(req.query.limit || 25)}`));
  app.get('/audit/alerts', allow('admin'), proxyHandler('audit', getAuditUrl, 'GET', () => '/internal/audit/alerts'));
  app.get('/audit/export', allow('admin'), proxyHandler('audit', getAuditUrl, 'GET', (req) => `/internal/audit/export?format=${encodeURIComponent(req.query.format || 'json')}`));

  app.locals.closeStores = closeRedis;
  return app;
}

let gatewayPromise = null;
async function initGateway() {
  if (!gatewayPromise) {
    gatewayPromise = (async () => {
      let User = DefaultUser;
      let UserProfile = DefaultUserProfile;
      let VaultToken = DefaultVaultToken;
      if (process.env.DATABASE_URL) {
        await runMigrations({
          connectionString: process.env.DATABASE_URL_UNPOOLED || process.env.DATABASE_URL,
        });
        const pool = createPgPool(process.env.DATABASE_URL);
        await pool.query('SELECT 1');
        ({ User, UserProfile, VaultToken } = createPgModels(pool));
      } else {
        const MONGO_URI = process.env.MONGO_URI || 'mongodb://127.0.0.1:27017/blastradius';
        if (mongoose.connection.readyState === 0) {
          await mongoose.connect(MONGO_URI);
        }
      }
      const serviceSecret = process.env.SERVICE_HMAC_SECRET || process.env.AUDIT_KEY;
      return createGatewayApp({
        secret: process.env.JWT_SECRET,
        serviceSecret,
        vaultKey: process.env.VAULT_KEY || process.env.JWT_SECRET,
        User,
        UserProfile,
        VaultToken,
      });
    })().catch((err) => {
      gatewayPromise = null;
      throw err;
    });
  }
  return gatewayPromise;
}

const vercelGatewayApp = express();
vercelGatewayApp.use(async (req, res, next) => {
  try {
    const inner = await initGateway();
    return inner(req, res, next);
  } catch (err) {
    console.error('gateway init failed:', err.message);
    return res.status(500).json({ error: 'Gateway initialization failed' });
  }
});

if (require.main === module && !process.env.VERCEL) {
  const PORT = Number(process.env.GATEWAY_PORT || process.env.PORT) || 3000;
  const HOST = process.env.HOST || '127.0.0.1';
  initGateway()
    .then(() => {
      vercelGatewayApp.listen(PORT, HOST, () => console.log(`gateway ready on ${HOST}:${PORT}`));
    })
    .catch((err) => {
      console.error('gateway DB failed:', err.message);
      process.exit(1);
    });
}

vercelGatewayApp.createGatewayApp = createGatewayApp;
module.exports = vercelGatewayApp;
