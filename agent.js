const { analyzeBlastRadius } = require('./graph');
const { CONTROL_MAP } = require('./compliance');
const { assertNoRawPii, sanitizePromptInput } = require('./security/piiGuard');
const { resolveLlmClient } = require('./llmClient');

const MITRE_BY_FINDING = {
  PASSWORD: { id: 'T1552.001', name: 'Credentials in Files' },
  API_SECRET: { id: 'T1552.001', name: 'Unsecured Credentials: API Keys' },
  AADHAAR: { id: 'T1114.001', name: 'Email Collection: Customer KYC PII' },
  PAN: { id: 'T1114.001', name: 'Email Collection: Tax Identifiers' },
  PASSPORT: { id: 'T1114.001', name: 'Email Collection: Official KYC Docs' },
  CARD: { id: 'T1530', name: 'Payment Card Data Exposure' },
  BANK_ACCOUNT: { id: 'T1114.001', name: 'Banking Account Metadata Collection' },
  UPI_ID: { id: 'T1114.001', name: 'Payment Handle Collection' },
  PHONE: { id: 'T1114.001', name: 'Customer Contact Harvesting' },
  IFSC: { id: 'T1087', name: 'Account Discovery: Routing Metadata' },
};

function enrichThreatContext(findings = []) {
  const mitreMap = new Map();
  const controls = [];
  const seenControls = new Set();

  for (const f of findings) {
    const ttp = MITRE_BY_FINDING[f.type];
    if (ttp) mitreMap.set(ttp.id, ttp);
    const ctrl = CONTROL_MAP[f.type];
    if (ctrl && !seenControls.has(ctrl.controlId)) {
      seenControls.add(ctrl.controlId);
      controls.push({ type: f.type, ...ctrl });
    }
  }
  return {
    mitreTechniques: [...mitreMap.values()],
    complianceControls: controls,
  };
}

const AGENT_TOOLS = [
  {
    name: 'get_employee_exposure',
    description: 'Fetch latest scan risk score and finding types/weights for an employee (never returns raw PII).',
    input_schema: {
      type: 'object',
      properties: { employeeId: { type: 'string' } },
      required: ['employeeId'],
    },
  },
  {
    name: 'analyze_blast_radius',
    description: 'Run BFS shortest-path reachability from employeeId to compute blastScore and exposed records.',
    input_schema: {
      type: 'object',
      properties: { employeeId: { type: 'string' } },
      required: ['employeeId'],
    },
  },
  {
    name: 'list_pending_tasks',
    description: 'List pending remediation tasks for an employee.',
    input_schema: {
      type: 'object',
      properties: { employeeId: { type: 'string' } },
      required: ['employeeId'],
    },
  },
  {
    name: 'lookup_policy',
    description: 'Retrieve grounded internal KYC security policy clauses using hybrid BM25 + TF-IDF RAG.',
    input_schema: {
      type: 'object',
      properties: { query: { type: 'string' }, topK: { type: 'number' } },
      required: ['query'],
    },
  },
];

function pickHighestImpactEdge(graph) {
  if (!graph?.edges || graph.edges.length === 0) return null;
  const hopMap = new Map((graph.nodes || []).map((n) => [n.id, n.hop]));
  let best = null;
  let bestScore = -1;

  for (const edge of graph.edges) {
    const hop = hopMap.get(edge.to) || 1;
    const impact = ((edge.recordsExposed || 0) + (edge.sensitivity || 5) * 20) / hop;
    if (impact > bestScore) {
      bestScore = impact;
      best = {
        from: edge.from,
        to: edge.to,
        relation: edge.relation,
        recordsExposed: edge.recordsExposed || 0,
        hop,
        impactScore: Math.round(impact),
      };
    }
  }
  return best;
}

function createAgentToolRunner({ Scan, Task, AccessEdge, rag }) {
  return async function executeTool(name, input) {
    const employeeId = String(input?.employeeId || '').trim();

    if (name === 'get_employee_exposure') {
      const latest = await Scan.findOne({ employeeId }).sort({ createdAt: -1 }).lean();
      return {
        employeeId,
        risk: latest ? latest.risk : 0,
        findings: latest ? latest.findings : [],
        scannedAt: latest ? latest.createdAt : null,
      };
    }

    if (name === 'analyze_blast_radius') {
      const edges = await AccessEdge.find().lean();
      return analyzeBlastRadius(employeeId, edges);
    }

    if (name === 'list_pending_tasks') {
      const pending = await Task.find({ employeeId, status: 'pending' }).sort({ createdAt: -1 }).lean();
      return pending.map((t) => ({ id: String(t._id), type: t.type, action: t.action, status: t.status }));
    }

    if (name === 'lookup_policy') {
      const matches = rag.retrieve(String(input?.query || 'KYC retention'), Math.min(Number(input?.topK) || 3, 5));
      return matches.map((m) => ({ id: m.id, title: m.title, score: m.score, content: m.content }));
    }

    throw new Error(`Unknown agent tool: ${name}`);
  };
}

/**
 * Bounded multi-step Security Triage AI Agent.
 * Uses Anthropic tool-calling when ANTHROPIC_API_KEY (or injected client) is available,
 * and falls back cleanly to a deterministic multi-tool planner otherwise.
 * Raw PII is never passed into any tool or LLM prompt.
 */
async function runTriageAgent(
  { employeeId, goal = 'Assess breach blast radius and prioritize remediation' },
  { Scan, Task, AccessEdge, rag, client = null, maxSteps = 5 }
) {
  assertNoRawPii(employeeId, 'employeeId');
  const safeGoal = sanitizePromptInput(goal, 240);
  const executeTool = createAgentToolRunner({ Scan, Task, AccessEdge, rag });
  const steps = [];
  const citations = new Map();

  const resolved = resolveLlmClient(client);
  const activeClient = resolved ? resolved.client : null;
  const activeMode = resolved ? resolved.mode : 'deterministic-planner';

  // Always compute graph recommendation deterministically for structured output
  const exposure = await executeTool('get_employee_exposure', { employeeId });
  const graph = await executeTool('analyze_blast_radius', { employeeId });
  const recommendedEdgeCut = pickHighestImpactEdge(graph);
  const { mitreTechniques, complianceControls } = enrichThreatContext(exposure.findings);

  if (activeClient) {
    const messages = [
      {
        role: 'user',
        content: `Investigate employee "${employeeId}". Goal: ${safeGoal}. Use the provided tools (never invent numbers or policy IDs) and produce a concise 3-4 sentence security triage plan.`,
      },
    ];

    for (let turn = 0; turn < maxSteps; turn += 1) {
      const response = await activeClient.messages.create({
        model: process.env.ANTHROPIC_MODEL || 'claude-sonnet-5-5',
        max_tokens: 600,
        system:
          'You are a banking DSPM security triage agent. Call tools to inspect exposure, blast radius, pending tasks, and policies. Cite [POL-XX] IDs accurately. Never request or output raw PII.',
        tools: AGENT_TOOLS,
        messages,
      });

      const toolUses = (response.content || []).filter((b) => b.type === 'tool_use');
      if (toolUses.length === 0 || response.stop_reason === 'end_turn') {
        const summary = (response.content || [])
          .filter((b) => b.type === 'text')
          .map((b) => b.text)
          .join('\n')
          .trim();

        return {
          mode: activeMode,
          employeeId,
          goal: safeGoal,
          summary: summary || 'Triage completed.',
          steps,
          citations: [...citations.values()],
          recommendedEdgeCut,
          mitreTechniques,
          complianceControls,
        };
      }

      messages.push({ role: 'assistant', content: response.content });
      const toolResults = [];
      for (const use of toolUses) {
        const output = await executeTool(use.name, use.input || { employeeId });
        if (use.name === 'lookup_policy' && Array.isArray(output)) {
          for (const c of output) citations.set(c.id, { id: c.id, title: c.title, score: c.score });
        }
        steps.push({ step: steps.length + 1, tool: use.name, input: use.input, summary: summarizeToolOutput(use.name, output) });
        toolResults.push({
          type: 'tool_result',
          tool_use_id: use.id,
          name: use.name,
          content: JSON.stringify(output),
        });
      }
      messages.push({ role: 'user', content: toolResults });
    }
  }

  // Deterministic multi-step planner fallback (runs when no Anthropic key is configured)
  steps.push({ step: 1, tool: 'get_employee_exposure', input: { employeeId }, summary: summarizeToolOutput('get_employee_exposure', exposure) });

  steps.push({ step: 2, tool: 'analyze_blast_radius', input: { employeeId }, summary: summarizeToolOutput('analyze_blast_radius', graph) });

  const pending = await executeTool('list_pending_tasks', { employeeId });
  steps.push({ step: 3, tool: 'list_pending_tasks', input: { employeeId }, summary: summarizeToolOutput('list_pending_tasks', pending) });

  const findingTerms = exposure.findings.map((f) => f.type).join(' ');
  const policyQuery = `${findingTerms || 'least privilege'} remediation blast radius verification`;
  const policies = await executeTool('lookup_policy', { query: policyQuery, topK: 3 });
  for (const c of policies) citations.set(c.id, { id: c.id, title: c.title, score: c.score });
  steps.push({ step: 4, tool: 'lookup_policy', input: { query: policyQuery, topK: 3 }, summary: summarizeToolOutput('lookup_policy', policies) });

  const summary = buildDeterministicSummary({
    employeeId,
    exposure,
    graph,
    pending,
    policies,
    recommendedEdgeCut,
    complianceControls,
  });

  return {
    mode: 'deterministic-planner',
    employeeId,
    goal: safeGoal,
    summary,
    steps,
    citations: [...citations.values()],
    recommendedEdgeCut,
    mitreTechniques,
    complianceControls,
  };
}

function summarizeToolOutput(toolName, out) {
  if (toolName === 'get_employee_exposure') {
    const types = (out.findings || []).map((f) => f.type).join(', ') || 'none';
    return `Risk ${out.risk} (findings: ${types})`;
  }
  if (toolName === 'analyze_blast_radius') {
    return `${out.reachableCount} reachable assets across ${out.maxHop} hops (${out.totalRecordsExposed} records, blastScore ${out.blastScore})`;
  }
  if (toolName === 'list_pending_tasks') {
    return `${out.length} pending remediation task(s)`;
  }
  if (toolName === 'lookup_policy') {
    return `Matched ${(out || []).map((m) => m.id).join(', ') || 'none'}`;
  }
  return 'completed';
}

function buildDeterministicSummary({
  employeeId,
  exposure,
  graph,
  pending,
  policies,
  recommendedEdgeCut,
  complianceControls = [],
}) {
  const citeIds = policies.map((p) => `[${p.id}]`).join(', ');
  const ctrlText = complianceControls.length
    ? ` Impacted controls: ${complianceControls.map((c) => c.controlId).join(', ')}.`
    : '';
  const cutText = recommendedEdgeCut
    ? `Cut highest-impact access edge ${recommendedEdgeCut.from} -> ${recommendedEdgeCut.to} (${recommendedEdgeCut.recordsExposed} records) first.`
    : 'Review standing downstream access edges.';
  return (
    `Employee ${employeeId} has scan risk ${exposure.risk} with ${pending.length} pending task(s) ` +
    `and ${graph.totalRecordsExposed} downstream reachable records (blastScore ${graph.blastScore}). ` +
    `${cutText}${ctrlText} Grounded in ${citeIds || 'internal KYC policies'}; re-scan after remediation to verify.`
  );
}

module.exports = { runTriageAgent, pickHighestImpactEdge, AGENT_TOOLS };
