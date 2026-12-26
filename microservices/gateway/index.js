require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const { LruCache } = require('../../cache');
const { MetricsCollector } = require('../../metrics');
const { createRoleGuard } = require('../../middleware/auth');
const {
  securityAndTelemetry,
  guardJsonAndPrototype,
  createExpensiveLimiter,
  createScanLimiter,
} = require('../../middleware/security');
const { createAuthRouter } = require('../../routes/auth');
const { signServiceRequest } = require('../../packages/shared/serviceAuth');
const { CircuitBreaker } = require('../../packages/shared/circuitBreaker');
const DefaultUser = require('../../models/User');
const { createPgPool } = require('../../db/pgPool');
const { createPgModels } = require('../../db/pgRepositories');

function createGatewayApp({
  secret,
  serviceSecret,
  vaultKey,
  User = DefaultUser,
  scannerUrl = process.env.SCANNER_SVC_URL || 'http://127.0.0.1:3001',
  aiRagUrl = process.env.AI_RAG_SVC_URL || 'http://127.0.0.1:3002',
  auditUrl = process.env.AUDIT_SVC_URL || 'http://127.0.0.1:3003',
} = {}) {
  if (!secret || secret.length < 32) throw new Error('JWT_SECRET kam se kam 32 chars');
  if (!serviceSecret || serviceSecret.length < 32) throw new Error('SERVICE_HMAC_SECRET kam se kam 32 chars');

  const app = express();
  app.disable('x-powered-by');
  const revokedTokens = new LruCache({ maxEntries: 2000, ttlMs: 60 * 60_000 });
  const metrics = new MetricsCollector({ windowSize: 1000 });
  const allow = createRoleGuard(secret, revokedTokens);
  const expensiveLimiter = createExpensiveLimiter();
  const scanLimiter = createScanLimiter();

  const breakers = {
    scanner: new CircuitBreaker({ name: 'scanner-svc', failureThreshold: 3, cooldownMs: 10_000 }),
    aiRag: new CircuitBreaker({ name: 'ai-rag-svc', failureThreshold: 3, cooldownMs: 10_000 }),
    audit: new CircuitBreaker({ name: 'audit-svc', failureThreshold: 5, cooldownMs: 10_000 }),
  };

  async function forward(breaker, baseUrl, method, internalPath, bodyObj, extraHeaders = {}) {
    return breaker.exec(async () => {
      const bodyString = bodyObj !== undefined ? JSON.stringify(bodyObj) : '';
      const hmacHeaders = signServiceRequest({
        serviceId: 'gateway',
        secret: serviceSecret,
        method,
        path: internalPath,
        bodyString,
      });

      const res = await fetch(`${baseUrl}${internalPath}`, {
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

  function proxyHandler(breakerKey, baseUrl, method, pathBuilder, bodyBuilder) {
    return async (req, res) => {
      try {
        const internalPath = pathBuilder(req);
        const bodyObj = bodyBuilder ? bodyBuilder(req) : req.method === 'GET' ? undefined : req.body;
        const out = await forward(breakers[breakerKey], baseUrl, method, internalPath, bodyObj);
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
  app.use(securityAndTelemetry(metrics));
  app.use(guardJsonAndPrototype());

  // Best-effort zero-trust audit forwarding on response finish
  app.use((req, res, next) => {
    const action = `${req.method} ${req.path}`;
    res.on('finish', () => {
      forward(breakers.audit, auditUrl, 'POST', '/internal/audit/record', {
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
      circuits: {
        scanner: breakers.scanner.stats(),
        aiRag: breakers.aiRag.stats(),
        audit: breakers.audit.stats(),
      },
    });
  });

  app.get('/metrics', allow('admin'), (_req, res) => res.json(metrics.snapshot()));
  app.get('/metrics/prometheus', allow('admin'), (_req, res) => {
    res.setHeader('Content-Type', 'text/plain; version=0.0.4; charset=utf-8');
    res.send(metrics.toPrometheus());
  });

  app.use(createAuthRouter({ User, secret, allow, revokedTokens, vaultKey: vaultKey || secret }));

  // Scanner Service routes
  app.post('/scan', allow('scanner'), scanLimiter, proxyHandler('scanner', scannerUrl, 'POST', () => '/internal/scan'));
  app.post('/scan/async', allow('scanner'), scanLimiter, proxyHandler('scanner', scannerUrl, 'POST', () => '/internal/scan/async'));
  app.post('/scan/image', allow('scanner'), expensiveLimiter, proxyHandler('scanner', scannerUrl, 'POST', () => '/internal/scan/image'));
  app.post('/scan/redact', allow('scanner', 'admin'), scanLimiter, proxyHandler('scanner', scannerUrl, 'POST', () => '/internal/scan/redact'));
  app.get('/jobs/:id', allow('scanner', 'admin'), proxyHandler('scanner', scannerUrl, 'GET', (req) => `/internal/jobs/${encodeURIComponent(req.params.id)}`));
  app.get('/risk', allow('admin'), proxyHandler('scanner', scannerUrl, 'GET', () => '/internal/risk'));
  app.get('/risk/:employeeId/history', allow('admin'), proxyHandler('scanner', scannerUrl, 'GET', (req) => `/internal/risk/${encodeURIComponent(req.params.employeeId)}/history`));
  app.get('/tasks', allow('admin'), proxyHandler('scanner', scannerUrl, 'GET', (req) => `/internal/tasks?status=${encodeURIComponent(req.query.status || 'pending')}`));
  app.post(
    '/tasks/:id/approve',
    allow('admin'),
    proxyHandler('scanner', scannerUrl, 'POST', (req) => `/internal/tasks/${encodeURIComponent(req.params.id)}/approve`, (req) => ({
      approvedBy: req.user.username,
    }))
  );
  app.post(
    '/tasks/:id/co-approve',
    allow('admin'),
    proxyHandler('scanner', scannerUrl, 'POST', (req) => `/internal/tasks/${encodeURIComponent(req.params.id)}/co-approve`, (req) => ({
      approvedBy: req.user.username,
    }))
  );
  app.post(
    '/tasks/:id/reject',
    allow('admin'),
    proxyHandler('scanner', scannerUrl, 'POST', (req) => `/internal/tasks/${encodeURIComponent(req.params.id)}/reject`, (req) => ({
      approvedBy: req.user.username,
      reason: req.body?.reason,
    }))
  );
  app.get('/compliance/posture', allow('admin'), async (_req, res) => {
    try {
      let chainIntact = true;
      try {
        const auditOut = await forward(breakers.audit, auditUrl, 'GET', '/internal/audit/verify');
        chainIntact = auditOut.payload?.firstBadIndex === -1;
      } catch {
        chainIntact = false;
      }
      const out = await forward(breakers.scanner, scannerUrl, 'GET', `/internal/compliance/posture?chainIntact=${chainIntact}`);
      return res.status(out.status).json(out.payload);
    } catch (err) {
      return res.status(err.status || 503).json({ error: err.message });
    }
  });
  app.get('/vault/:employeeId', allow('admin'), proxyHandler('scanner', scannerUrl, 'GET', (req) => `/internal/vault/${encodeURIComponent(req.params.employeeId)}`));

  // AI & RAG Service routes
  app.post('/rag/query', allow('admin', 'scanner'), proxyHandler('aiRag', aiRagUrl, 'POST', () => '/internal/rag/query'));
  app.get('/blast-radius/:employeeId', allow('admin'), proxyHandler('aiRag', aiRagUrl, 'GET', (req) => `/internal/blast-radius/${encodeURIComponent(req.params.employeeId)}`));
  app.post('/blast-radius/:employeeId/simulate', allow('admin'), proxyHandler('aiRag', aiRagUrl, 'POST', (req) => `/internal/blast-radius/${encodeURIComponent(req.params.employeeId)}/simulate`));
  app.post('/graph/edges', allow('admin'), proxyHandler('aiRag', aiRagUrl, 'POST', () => '/internal/graph/edges'));
  app.delete('/graph/edges', allow('admin'), proxyHandler('aiRag', aiRagUrl, 'DELETE', () => '/internal/graph/edges'));
  app.post('/tasks/:id/draft', allow('admin'), expensiveLimiter, proxyHandler('aiRag', aiRagUrl, 'POST', (req) => `/internal/tasks/${encodeURIComponent(req.params.id)}/draft`));
  app.post('/agent/triage', allow('admin'), expensiveLimiter, proxyHandler('aiRag', aiRagUrl, 'POST', () => '/internal/agent/triage'));

  // Audit Ledger Service routes
  app.get('/audit/verify', allow('admin'), proxyHandler('audit', auditUrl, 'GET', () => '/internal/audit/verify'));
  app.get('/audit/proof', allow('admin'), proxyHandler('audit', auditUrl, 'GET', () => '/internal/audit/proof'));
  app.get('/audit/logs', allow('admin'), proxyHandler('audit', auditUrl, 'GET', (req) => `/internal/audit/logs?limit=${encodeURIComponent(req.query.limit || 25)}`));
  app.get('/audit/alerts', allow('admin'), proxyHandler('audit', auditUrl, 'GET', () => '/internal/audit/alerts'));
  app.get('/audit/export', allow('admin'), proxyHandler('audit', auditUrl, 'GET', (req) => `/internal/audit/export?format=${encodeURIComponent(req.query.format || 'json')}`));

  return app;
}

if (require.main === module) {
  const PORT = Number(process.env.GATEWAY_PORT || process.env.PORT) || 3000;
  const HOST = process.env.HOST || '127.0.0.1';
  const MONGO_URI = process.env.MONGO_URI || 'mongodb://127.0.0.1:27017/blastradius';
  const serviceSecret = process.env.SERVICE_HMAC_SECRET || process.env.AUDIT_KEY;

  (async () => {
    let User = DefaultUser;
    if (process.env.DATABASE_URL) {
      const pool = createPgPool(process.env.DATABASE_URL);
      await pool.query('SELECT 1');
      ({ User } = createPgModels(pool));
    } else {
      await mongoose.connect(MONGO_URI);
    }
    const app = createGatewayApp({
      secret: process.env.JWT_SECRET,
      serviceSecret,
      vaultKey: process.env.VAULT_KEY || process.env.JWT_SECRET,
      User,
    });
    app.listen(PORT, HOST, () => console.log(`gateway ready on ${HOST}:${PORT}`));
  })().catch((err) => {
    console.error('gateway DB failed:', err.message);
    process.exit(1);
  });
}

module.exports = { createGatewayApp };
