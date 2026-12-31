const fs = require('fs');
const path = require('path');
const express = require('express');
const { scan } = require('./scanner');
const draftReminder = require('./assist');
const { scanImageBuffer } = require('./ocr');
const { createRedisBackedStores } = require('./redisStore');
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
const { createOtpService } = require('./services/otpService');
const { createDigilockerService } = require('./services/digilockerService');
const { createAuthRouter } = require('./routes/auth');
const { createScanRouter } = require('./routes/scan');
const { createRiskRouter } = require('./routes/risk');
const { createProfileRouter } = require('./routes/profile');
const { createDigilockerRouter } = require('./routes/digilocker');
const { createTasksRouter } = require('./routes/tasks');
const { createRagRouter } = require('./routes/rag');
const { createAuditRouter } = require('./routes/audit');
const { createAgentRouter } = require('./routes/agent');
const DefaultScan = require('./models/Scan');
const DefaultUser = require('./models/User');
const DefaultUserProfile = require('./models/UserProfile');
const DefaultVaultToken = require('./models/VaultToken');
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
    redisUrl = process.env.REDIS_URL || '',
    databaseMode = process.env.DATABASE_URL ? 'neon-postgres' : 'mongodb',
    verifyClerkSession,
  } = {}
) {
  const Scan = models.Scan || DefaultScan;
  const User = models.User || DefaultUser;
  const UserProfile = models.UserProfile || DefaultUserProfile;
  const VaultToken = models.VaultToken || DefaultVaultToken;
  const Audit = models.Audit || DefaultAudit;
  const Task = models.Task || DefaultTask;
  const AccessEdge = models.AccessEdge || DefaultAccessEdge;
  if (!secret || secret.length < 32) {
    throw new Error('JWT_SECRET must be at least 32 characters');
  }
  if (!auditKey || auditKey.length < 32) {
    throw new Error('AUDIT_KEY must be at least 32 characters');
  }

  const app = express();
  app.disable('x-powered-by');
  const { riskCache, revokedTokens, otpStore, presenceStore, close: closeRedis } = createRedisBackedStores({ redisUrl });
  const vaultKey = process.env.VAULT_KEY || secret;
  const otpService = createOtpService({ otpStore, secret: vaultKey });
  const digilockerService = createDigilockerService({ otpStore, secret: vaultKey });
  const scanQueue = new JobQueue({ concurrency: 2, maxQueueSize: 50 });
  const metrics = new MetricsCollector({ windowSize: 1000 });
  const allow = createRoleGuard(secret, revokedTokens);
  const scanService = createScanService({ Scan, Task, riskCache });
  const expensiveLimiter = createExpensiveLimiter();
  const scanLimiter = createScanLimiter();

  app.use(express.json({ limit: '4mb' }));
  app.use((req, _res, next) => {
    if (req.url === '/api') req.url = '/';
    else if (req.url.startsWith('/api/')) req.url = req.url.slice(4);
    next();
  });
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
      vaultKey,
      verifyClerkSession,
    })
  );
  app.use(createProfileRouter({ allow, User, UserProfile, Scan, VaultToken, riskCache, presenceStore, vaultKey }));
  app.use(
    createDigilockerRouter({
      allow,
      digilockerService,
      User,
      UserProfile,
      VaultToken,
      riskCache,
      presenceStore,
      vaultKey,
    })
  );
  app.use(createScanRouter({ allow, scan, scanImage, scanQueue, scanService, scanLimiter, expensiveLimiter, presenceStore }));
  app.use(createRiskRouter({ allow, User, UserProfile, Scan, AccessEdge, Task, Audit, auditKey, verify, riskCache, presenceStore }));
  app.use(createTasksRouter({ allow, Task, rag, draft, expensiveLimiter }));
  app.use(createRagRouter({ allow, rag }));
  app.use(createAuditRouter({ allow, Audit, auditKey, verify }));
  app.use(createAgentRouter({ allow, Scan, Task, AccessEdge, rag, agentRunner, expensiveLimiter }));

  app.locals.closeStores = closeRedis;

  // Serve built React Security Console in production/Docker while keeping strict CSP on API routes
  const clientDist = path.join(__dirname, 'client', 'dist');
  if (fs.existsSync(path.join(clientDist, 'index.html'))) {
    const clerkEnabled = Boolean(
      process.env.CLERK_PUBLISHABLE_KEY || process.env.VITE_CLERK_PUBLISHABLE_KEY || process.env.CLERK_SECRET_KEY
    );
    const uiCsp = clerkEnabled
      ? "default-src 'self'; script-src 'self' https://*.clerk.accounts.dev https://*.clerk.com https://challenges.cloudflare.com; style-src 'self' 'unsafe-inline'; img-src 'self' data: https://img.clerk.com https://*.clerk.com https://*.googleusercontent.com; font-src 'self' data: https://*.clerk.com https://*.clerk.accounts.dev; connect-src 'self' https://*.clerk.accounts.dev https://*.clerk.com https://clerk-telemetry.com https://challenges.cloudflare.com; frame-src https://*.clerk.accounts.dev https://*.clerk.com https://challenges.cloudflare.com https://accounts.google.com; worker-src 'self' blob:; frame-ancestors 'none'"
      : "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'";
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
