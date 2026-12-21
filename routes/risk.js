const express = require('express');
const { analyzeBlastRadius } = require('../graph');

function createRiskRouter({ allow, Scan, AccessEdge, riskCache }) {
  const router = express.Router();

  router.get('/risk', allow('admin'), async (_req, res) => {
    try {
      const cached = riskCache.get('risk:all');
      if (cached) {
        res.set('X-Cache', 'HIT');
        return res.json(cached);
      }

      const list = await Scan.aggregate([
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

      riskCache.set('risk:all', list);
      res.set('X-Cache', 'MISS');
      return res.json(list);
    } catch (err) {
      console.error('Risk error:', err.message);
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  router.get('/blast-radius/:employeeId', allow('admin'), async (req, res) => {
    try {
      const employeeId = req.params.employeeId.trim();
      if (!employeeId) return res.status(400).json({ error: 'employeeId chahiye' });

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
      console.error('Blast radius error:', err.message);
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  router.post('/graph/edges', allow('admin'), async (req, res) => {
    try {
      const { from, to, toType, relation, sensitivity, recordsExposed } = req.body || {};
      if (typeof from !== 'string' || !from.trim() || typeof to !== 'string' || !to.trim()) {
        return res.status(400).json({ error: 'from aur to chahiye' });
      }
      const edge = await AccessEdge.findOneAndUpdate(
        { from: from.trim(), to: to.trim() },
        {
          toType: toType || 'shared_drive',
          relation: relation || 'reads_drive',
          sensitivity: Number(sensitivity) || 5,
          recordsExposed: Number(recordsExposed) || 0,
        },
        { upsert: true, returnDocument: 'after' }
      );
      return res.json(edge);
    } catch (err) {
      console.error('Graph edge error:', err.message);
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  return router;
}

module.exports = { createRiskRouter };
