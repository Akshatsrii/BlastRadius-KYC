const express = require('express');
const { runTriageAgent } = require('../agent');

function createAgentRouter({ allow, Scan, Task, AccessEdge, rag, agentRunner = runTriageAgent, expensiveLimiter }) {
  const router = express.Router();
  const applyExpensiveLimit = expensiveLimiter ? [expensiveLimiter] : [];

  router.post('/agent/triage', allow('admin'), ...applyExpensiveLimit, async (req, res) => {
    try {
      const { employeeId, goal } = req.body || {};
      if (typeof employeeId !== 'string' || !employeeId.trim()) {
        return res.status(400).json({ error: 'Account identifier is required' });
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
      if (err.status === 400) {
        return res.status(400).json({ error: err.message });
      }
      console.error('Agent triage error:', err.message);
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  return router;
}

module.exports = { createAgentRouter };
