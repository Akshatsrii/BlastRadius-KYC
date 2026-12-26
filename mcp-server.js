require('dotenv').config();
const mongoose = require('mongoose');
const { z } = require('zod');
const { McpServer } = require('@modelcontextprotocol/sdk/server/mcp.js');
const { StdioServerTransport } = require('@modelcontextprotocol/sdk/server/stdio.js');
const { scan } = require('./scanner');
const { PolicyRag } = require('./rag');
const { analyzeBlastRadius, simulateEdgeCuts } = require('./graph');
const { redactPii } = require('./security/piiGuard');
const { verify } = require('./audit');
const { runTriageAgent } = require('./agent');
const DefaultScan = require('./models/Scan');
const DefaultAudit = require('./models/Audit');
const DefaultTask = require('./models/Task');
const DefaultAccessEdge = require('./models/AccessEdge');
const { createPgPool } = require('./db/pgPool');
const { createPgModels } = require('./db/pgRepositories');

function jsonResult(payload) {
  return {
    content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
  };
}

let cachedPgModels = null;

function createMcpTools({
  rag = new PolicyRag(),
  auditKey = process.env.AUDIT_KEY || '',
  models: injectedModels = {},
  ensureDb,
} = {}) {
  let activeModels = {
    Scan: injectedModels.Scan || DefaultScan,
    Audit: injectedModels.Audit || DefaultAudit,
    Task: injectedModels.Task || DefaultTask,
    AccessEdge: injectedModels.AccessEdge || DefaultAccessEdge,
  };

  const connectDb =
    ensureDb ||
    (async () => {
      if (process.env.DATABASE_URL) {
        if (!cachedPgModels) {
          const pool = createPgPool(process.env.DATABASE_URL);
          await pool.query('SELECT 1');
          cachedPgModels = createPgModels(pool);
        }
        activeModels = cachedPgModels;
        return;
      }
      if (mongoose.connection.readyState !== 1) {
        await mongoose.connect(process.env.MONGO_URI || 'mongodb://127.0.0.1:27017/blastradius');
      }
    });
  return {
    scan_text: async ({ mails }) => {
      const findings = scan(mails);
      const risk = findings.reduce((s, f) => s + f.weight, 0);
      return jsonResult({ risk, findings });
    },

    redact_text: async ({ mails }) => {
      let totalRedacted = 0;
      const typeSet = new Set();
      const redactedMails = mails.map((m) => {
        const r = redactPii(m);
        totalRedacted += r.count;
        r.types.forEach((t) => typeSet.add(t));
        return r.redactedText;
      });
      return jsonResult({ redactedMails, totalRedacted, types: [...typeSet] });
    },

    query_security_policy: async ({ query, topK = 3 }) => {
      const matches = rag.retrieve(query, topK);
      return jsonResult({ query, matches });
    },

    get_blast_radius: async ({ employeeId }) => {
      let edges = [];
      try {
        await connectDb();
        edges = await activeModels.AccessEdge.find().lean();
      } catch {
        // Fallback to default topology when DB is unavailable
        edges = [];
      }
      return jsonResult(analyzeBlastRadius(employeeId, edges));
    },

    simulate_blast_cut: async ({ employeeId, cutEdges = [] }) => {
      let edges = [];
      try {
        await connectDb();
        edges = await activeModels.AccessEdge.find().lean();
      } catch {
        edges = [];
      }
      return jsonResult(simulateEdgeCuts(employeeId, edges, cutEdges));
    },

    get_risk_ranking: async () => {
      await connectDb();
      const list = await activeModels.Scan.aggregate([
        { $sort: { createdAt: -1 } },
        {
          $group: {
            _id: '$employeeId',
            risk: { $first: '$risk' },
            findings: { $first: '$findings' },
            scannedAt: { $first: '$createdAt' },
          },
        },
        { $sort: { risk: -1 } },
      ]);
      return jsonResult(list);
    },

    verify_audit_chain: async () => {
      if (!auditKey || auditKey.length < 32) {
        return jsonResult({ error: 'AUDIT_KEY (32+ chars) not configured' });
      }
      await connectDb();
      const entries = await activeModels.Audit.find().sort({ seq: 1 }).lean();
      return jsonResult({ entries: entries.length, firstBadIndex: verify(entries, auditKey) });
    },

    run_triage_agent: async ({ employeeId, goal }) => {
      await connectDb();
      const report = await runTriageAgent(
        { employeeId, goal },
        { Scan: activeModels.Scan, Task: activeModels.Task, AccessEdge: activeModels.AccessEdge, rag }
      );
      return jsonResult(report);
    },
  };
}

function buildMcpServer(options = {}) {
  const server = new McpServer({
    name: 'blastradius-kyc',
    version: '1.0.0',
  });
  const tools = createMcpTools(options);

  server.registerTool(
    'scan_text',
    {
      title: 'Scan Text for KYC PII',
      description: 'Scan synthetic text/emails for Aadhaar, PAN, and credentials. Never returns raw PII.',
      inputSchema: { mails: z.array(z.string()).min(1) },
    },
    tools.scan_text
  );

  server.registerTool(
    'query_security_policy',
    {
      title: 'Query KYC Security Policy (RAG)',
      description: 'Retrieve grounded KYC data-retention and remediation policy clauses via hybrid BM25 + TF-IDF search.',
      inputSchema: {
        query: z.string().min(2),
        topK: z.number().int().min(1).max(8).optional(),
      },
    },
    tools.query_security_policy
  );

  server.registerTool(
    'get_blast_radius',
    {
      title: 'Analyze Employee Blast Radius',
      description: 'Run BFS shortest-path reachability from an employee node to downstream mailboxes, drives, and KYC vaults.',
      inputSchema: { employeeId: z.string().min(1) },
    },
    tools.get_blast_radius
  );

  server.registerTool(
    'get_risk_ranking',
    {
      title: 'Get Employee Risk Ranking',
      description: 'Return per-employee latest scan risk scores ordered highest-risk first.',
      inputSchema: {},
    },
    tools.get_risk_ranking
  );

  server.registerTool(
    'verify_audit_chain',
    {
      title: 'Verify Audit Hash Chain',
      description: 'Verify HMAC-SHA256 sequential audit log integrity.',
      inputSchema: {},
    },
    tools.verify_audit_chain
  );

  server.registerTool(
    'run_triage_agent',
    {
      title: 'Run Autonomous Security Triage Agent',
      description: 'Run bounded multi-step AI triage over exposure, BFS blast radius, pending tasks, and Policy RAG.',
      inputSchema: {
        employeeId: z.string().min(1),
        goal: z.string().optional(),
      },
    },
    tools.run_triage_agent
  );

  server.registerTool(
    'simulate_blast_cut',
    {
      title: 'Simulate What-If Blast Radius Edge Cut',
      description: 'Simulate removing one or more access graph edges and quantify exposed customer records saved.',
      inputSchema: {
        employeeId: z.string().min(1),
        cutEdges: z
          .array(
            z.object({
              from: z.string().min(1),
              to: z.string().min(1),
            })
          )
          .optional(),
      },
    },
    tools.simulate_blast_cut
  );

  server.registerTool(
    'redact_text',
    {
      title: 'Safe Zero-Persistence PII Redactor',
      description: 'Redact Aadhaar, PAN, Cards, Passwords, Passports, UPI IDs, and API Secrets in-memory.',
      inputSchema: { mails: z.array(z.string()).min(1).max(100) },
    },
    tools.redact_text
  );

  return server;
}

if (require.main === module) {
  (async () => {
    const server = buildMcpServer();
    const transport = new StdioServerTransport();
    await server.connect(transport);
  })().catch((err) => {
    console.error('MCP server failed:', err.message);
    process.exit(1);
  });
}

module.exports = { buildMcpServer, createMcpTools };
