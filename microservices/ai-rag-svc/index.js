require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const { verifyServiceAuth } = require('../../packages/shared/serviceAuth');
const { PolicyRag } = require('../../rag');
const { analyzeBlastRadius, simulateEdgeCuts } = require('../../graph');
const draftReminder = require('../../assist');
const { runTriageAgent } = require('../../agent');
const DefaultScan = require('../../models/Scan');
const DefaultTask = require('../../models/Task');
const DefaultAccessEdge = require('../../models/AccessEdge');
const { createPgPool } = require('../../db/pgPool');
const { createPgModels } = require('../../db/pgRepositories');

const OBJECT_ID_RE = /^(?:[a-f\d]{24}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/i;
const NODE_ID_RE = /^[a-zA-Z0-9._:-]{1,80}$/;
const ALLOWED_TYPES = new Set(['employee', 'mailbox', 'shared_drive', 'kyc_vault', 'crm_export']);
const ALLOWED_RELATIONS = new Set(['owns_mailbox', 'reads_drive', 'exports_report', 'accesses_vault']);

function createAiRagServiceApp({
  serviceSecret,
  rag = new PolicyRag(),
  draft = draftReminder,
  agentRunner = runTriageAgent,
  models = {},
} = {}) {
  const Scan = models.Scan || DefaultScan;
  const Task = models.Task || DefaultTask;
  const AccessEdge = models.AccessEdge || DefaultAccessEdge;
  if (!serviceSecret || serviceSecret.length < 32) {
    throw new Error('SERVICE_HMAC_SECRET must be at least 32 characters');
  }

  const app = express();
  app.use(
    express.json({
      limit: '1mb',
      verify: (req, _res, buf) => {
        req.rawBody = buf.toString('utf8');
      },
    })
  );

  app.get('/health', (_req, res) =>
    res.json({ ok: true, service: 'ai-rag-svc', policyChunks: rag.chunks.length })
  );

  const guard = verifyServiceAuth(serviceSecret);

  app.post('/internal/rag/query', guard, (req, res) => {
    const { query, topK } = req.body || {};
    if (typeof query !== 'string' || !query.trim()) {
      return res.status(400).json({ error: 'query is required' });
    }
    const k = Math.min(Math.max(Number(topK) || 3, 1), 8);
    return res.json({ query: query.trim(), matches: rag.retrieve(query.trim(), k) });
  });

  app.get('/internal/blast-radius/:employeeId', guard, async (req, res) => {
    try {
      const employeeId = req.params.employeeId.trim();
      if (!employeeId) return res.status(400).json({ error: 'employeeId is required' });
      const [edges, latestScan] = await Promise.all([
        AccessEdge.find().lean(),
        Scan.findOne({ employeeId }).sort({ createdAt: -1 }).lean(),
      ]);
      const graph = analyzeBlastRadius(employeeId, edges);
      return res.json({
        ...graph,
        scanRisk: latestScan ? latestScan.risk : 0,
        findings: latestScan ? latestScan.findings : [],
      });
    } catch (err) {
      return res.status(500).json({ error: err.message });
    }
  });

  app.post('/internal/graph/edges', guard, async (req, res) => {
    try {
      const { from, to, toType, relation, sensitivity, recordsExposed } = req.body || {};
      if (
        typeof from !== 'string' ||
        typeof to !== 'string' ||
        !NODE_ID_RE.test(from.trim()) ||
        !NODE_ID_RE.test(to.trim()) ||
        from.trim() === to.trim()
      ) {
        return res.status(400).json({ error: 'Valid non-self-loop source and target node IDs are required' });
      }
      const edge = await AccessEdge.findOneAndUpdate(
        { from: from.trim(), to: to.trim() },
        {
          toType: ALLOWED_TYPES.has(toType) ? toType : 'shared_drive',
          relation: ALLOWED_RELATIONS.has(relation) ? relation : 'reads_drive',
          sensitivity: Math.min(Math.max(Math.round(Number(sensitivity) || 5), 1), 10),
          recordsExposed: Math.min(Math.max(Math.round(Number(recordsExposed) || 0), 0), 10_000_000),
        },
        { upsert: true, returnDocument: 'after' }
      );
      return res.json(edge);
    } catch (err) {
      return res.status(500).json({ error: err.message });
    }
  });

  app.post('/internal/blast-radius/:employeeId/simulate', guard, async (req, res) => {
    try {
      const employeeId = req.params.employeeId.trim();
      if (!employeeId) return res.status(400).json({ error: 'employeeId is required' });
      const { cutEdges } = req.body || {};
      if (!Array.isArray(cutEdges) || cutEdges.length > 20) {
        return res.status(400).json({ error: 'cutEdges array (<=20) is required' });
      }
      const cleanCuts = cutEdges
        .filter((e) => e && typeof e.from === 'string' && typeof e.to === 'string')
        .map((e) => ({ from: e.from.trim(), to: e.to.trim() }));
      const edges = await AccessEdge.find().lean();
      return res.json(simulateEdgeCuts(employeeId, edges, cleanCuts));
    } catch (err) {
      return res.status(500).json({ error: err.message });
    }
  });

  app.delete('/internal/graph/edges', guard, async (req, res) => {
    try {
      const { from, to } = req.body || {};
      if (
        typeof from !== 'string' ||
        typeof to !== 'string' ||
        !NODE_ID_RE.test(from.trim()) ||
        !NODE_ID_RE.test(to.trim())
      ) {
        return res.status(400).json({ error: 'Valid source and target node IDs are required' });
      }
      const deleted = await AccessEdge.findOneAndDelete({ from: from.trim(), to: to.trim() });
      if (!deleted) return res.status(404).json({ error: 'Custom edge not found' });
      return res.json({ deleted: true, from: deleted.from, to: deleted.to });
    } catch (err) {
      return res.status(500).json({ error: err.message });
    }
  });

  app.post('/internal/tasks/:id/draft', guard, async (req, res) => {
    try {
      if (!OBJECT_ID_RE.test(req.params.id)) return res.status(400).json({ error: 'Invalid task id' });
      const task = await Task.findById(req.params.id);
      if (!task) return res.status(404).json({ error: 'Task not found' });
      const citations = rag.retrieve(`${task.type} ${task.action}`, 2);
      const text = await draft([{ type: task.type }], undefined, citations);
      return res.json({ draft: text, citations });
    } catch (err) {
      if (err.status === 503 || err.status === 400) {
        return res.status(err.status).json({ error: err.message });
      }
      return res.status(500).json({ error: err.message });
    }
  });

  app.post('/internal/agent/triage', guard, async (req, res) => {
    try {
      const { employeeId, goal } = req.body || {};
      if (typeof employeeId !== 'string' || !employeeId.trim()) {
        return res.status(400).json({ error: 'employeeId is required' });
      }
      const report = await agentRunner(
        {
          employeeId: employeeId.trim(),
          goal: typeof goal === 'string' && goal.trim() ? goal.trim() : undefined,
        },
        { Scan, Task, AccessEdge, rag }
      );
      return res.json(report);
    } catch (err) {
      if (err.status === 400) return res.status(400).json({ error: err.message });
      return res.status(500).json({ error: err.message });
    }
  });

  return app;
}

let aiRagAppPromise = null;
async function initAiRagService() {
  if (!aiRagAppPromise) {
    aiRagAppPromise = (async () => {
      let models = {};
      if (process.env.DATABASE_URL) {
        const pool = createPgPool(process.env.DATABASE_URL);
        await pool.query('SELECT 1');
        models = createPgModels(pool);
      } else if (mongoose.connection.readyState === 0) {
        const MONGO_URI = process.env.MONGO_URI || 'mongodb://127.0.0.1:27017/blastradius';
        await mongoose.connect(MONGO_URI);
      }
      const serviceSecret = process.env.SERVICE_HMAC_SECRET || process.env.AUDIT_KEY;
      return createAiRagServiceApp({ serviceSecret, models });
    })().catch((err) => {
      aiRagAppPromise = null;
      throw err;
    });
  }
  return aiRagAppPromise;
}

const vercelAiRagApp = express();
vercelAiRagApp.use(async (req, res, next) => {
  try {
    const inner = await initAiRagService();
    return inner(req, res, next);
  } catch (err) {
    console.error('ai-rag-svc init failed:', err.message);
    return res.status(500).json({ error: 'AI RAG service initialization failed' });
  }
});

if (require.main === module && !process.env.VERCEL) {
  const PORT = Number(process.env.AI_RAG_SVC_PORT || process.env.PORT) || 3002;
  const HOST = process.env.HOST || '127.0.0.1';
  initAiRagService()
    .then(() => {
      vercelAiRagApp.listen(PORT, HOST, () => console.log(`ai-rag-svc ready on ${HOST}:${PORT}`));
    })
    .catch((err) => {
      console.error('ai-rag-svc DB failed:', err.message);
      process.exit(1);
    });
}

vercelAiRagApp.createAiRagServiceApp = createAiRagServiceApp;
module.exports = vercelAiRagApp;
