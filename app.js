const fs = require('fs');
const path = require('path');
const express = require('express');
const { scan } = require('./scanner');
const draftReminder = require('./assist');
const { scanImageBuffer } = require('./ocr');
const { LruCache } = require('./cache');
const { JobQueue } = require('./queue');
const { PolicyRag } = require('./rag');
const { MetricsCollector } = require('./metrics');
const {
  securityAndTelemetry,
  guardJsonAndPrototype,
  createExpensiveLimiter,
  createScanLimiter,
} = require('./middleware/security');
const { createRoleGuard } = require('./middleware/auth');
const { createScanService } = require('./services/scanService');
const { createAuthRouter } = require('./routes/auth');
const { createScanRouter } = require('./routes/scan');
const { createRiskRouter } = require('./routes/risk');
const { createTasksRouter } = require('./routes/tasks');
const { createRagRouter } = require('./routes/rag');
const { createAuditRouter } = require('./routes/audit');
const { createAgentRouter } = require('./routes/agent');
const DefaultScan = require('./models/Scan');
const DefaultUser = require('./models/User');
const DefaultAudit = require('./models/Audit');
const DefaultTask = require('./models/Task');
const DefaultAccessEdge = require('./models/AccessEdge');
const { record, verify } = require('./audit');

module.exports = function createApp(
  secret,
  auditKey,
  {
    draft = draftReminder,
    scanImage = scanImageBuffer,
    rag = new PolicyRag(),
    agentRunner,
    models = {},
    databaseMode = process.env.DATABASE_URL ? 'neon-postgres' : 'mongodb',
  } = {}
) {
  const Scan = models.Scan || DefaultScan;
  const User = models.User || DefaultUser;
  const Audit = models.Audit || DefaultAudit;
  const Task = models.Task || DefaultTask;
  const AccessEdge = models.AccessEdge || DefaultAccessEdge;
  if (!secret || secret.length < 32) {
    throw new Error('JWT_SECRET kam se kam 32 characters');
  }
  if (!auditKey || auditKey.length < 32) {
    throw new Error('AUDIT_KEY kam se kam 32 characters');
  }

  const app = express();
  app.disable('x-powered-by');
  const riskCache = new LruCache({ maxEntries: 200, ttlMs: 30_000 });
  const revokedTokens = new LruCache({ maxEntries: 2000, ttlMs: 60 * 60_000 });
  const scanQueue = new JobQueue({ concurrency: 2, maxQueueSize: 50 });
  const metrics = new MetricsCollector({ windowSize: 1000 });
  const allow = createRoleGuard(secret, revokedTokens);
  const scanService = createScanService({ Scan, Task, riskCache });
  const expensiveLimiter = createExpensiveLimiter();
  const scanLimiter = createScanLimiter();

  app.use(express.json({ limit: '4mb' }));
  app.use(securityAndTelemetry(metrics));
  app.use(guardJsonAndPrototype());

  app.use((req, res, next) => {
    const action = `${req.method} ${req.path}`;
    res.on('finish', () => {
      record(
        { username: req.user?.username || 'unknown', action, status: res.statusCode },
        auditKey,
        Audit
      );
    });
    next();
  });

  app.get('/health', (_req, res) => {
    res.json({
      ok: true,
      database: databaseMode,
      cache: riskCache.stats(),
      queue: scanQueue.stats(),
      policyChunks: rag.chunks.length,
    });
  });

  app.get('/metrics', allow('admin'), (_req, res) => {
    res.json(
      metrics.snapshot({
        cacheStats: riskCache.stats(),
        queueStats: scanQueue.stats(),
      })
    );
  });

  app.get('/metrics/prometheus', allow('admin'), (_req, res) => {
    res.setHeader('Content-Type', 'text/plain; version=0.0.4; charset=utf-8');
    res.send(
      metrics.toPrometheus({
        cacheStats: riskCache.stats(),
        queueStats: scanQueue.stats(),
      })
    );
  });

  app.use(createAuthRouter({ User, secret, allow, revokedTokens, vaultKey: process.env.VAULT_KEY || secret }));
  app.use(createScanRouter({ allow, scan, scanImage, scanQueue, scanService, scanLimiter, expensiveLimiter }));
  app.use(createRiskRouter({ allow, Scan, AccessEdge, Task, Audit, auditKey, verify, riskCache }));
  app.use(createTasksRouter({ allow, Task, rag, draft, expensiveLimiter }));
  app.use(createRagRouter({ allow, rag }));
  app.use(createAuditRouter({ allow, Audit, auditKey, verify }));
  app.use(createAgentRouter({ allow, Scan, Task, AccessEdge, rag, agentRunner, expensiveLimiter }));

  // Serve built React Security Console in production/Docker while keeping strict CSP on API routes
  const clientDist = path.join(__dirname, 'client', 'dist');
  if (fs.existsSync(path.join(clientDist, 'index.html'))) {
    const uiCsp =
      "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'";
    app.use((req, res, next) => {
      if (req.method === 'GET') {
        res.setHeader('Content-Security-Policy', uiCsp);
        const isHashedBundle = /^\/assets\/index-[A-Za-z0-9_-]+\.(js|css)$/.test(req.path);
        res.setHeader(
          'Cache-Control',
          isHashedBundle ? 'public, max-age=31536000, immutable' : req.path.startsWith('/assets/') ? 'public, max-age=300' : 'no-store'
        );
      }
      next();
    });
    app.use(express.static(clientDist));
    app.get('*', (req, res, next) => {
      if (req.headers.accept && req.headers.accept.includes('text/html')) {
        return res.sendFile(path.join(clientDist, 'index.html'));
      }
      return next();
    });
  }

  return app;
};
