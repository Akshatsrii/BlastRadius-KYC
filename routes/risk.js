const express = require('express');
const { analyzeBlastRadius, simulateEdgeCuts } = require('../graph');
const { computeCompliancePosture } = require('../compliance');

const NODE_ID_RE = /^[a-zA-Z0-9._:-]{1,80}$/;
const ALLOWED_TYPES = new Set(['employee', 'mailbox', 'shared_drive', 'kyc_vault', 'crm_export']);
const ALLOWED_RELATIONS = new Set(['owns_mailbox', 'reads_drive', 'exports_report', 'accesses_vault']);

function createRiskRouter({ allow, User, UserProfile, Scan, AccessEdge, Task, Audit, auditKey, verify, riskCache, presenceStore }) {
  const router = express.Router();

  router.get('/admin/users', allow('admin'), async (_req, res) => {
    try {
      const cached = riskCache?.getAsync ? await riskCache.getAsync('admin:users') : riskCache?.get('admin:users');
      const onlineSet = presenceStore ? await presenceStore.listOnline() : new Set();

      if (cached) {
        return res.json(cached.map((u) => ({ ...u, online: onlineSet.has(u.username) })));
      }

      let directory = [];
      if (UserProfile && typeof UserProfile.listDirectory === 'function') {
        directory = await UserProfile.listDirectory();
      } else if (User && typeof User.find === 'function') {
        const users = await User.find().select('-passwordHash -mfaSecretEnc').lean();
        const profiles = UserProfile && typeof UserProfile.find === 'function' ? await UserProfile.find().lean() : [];
        const profileMap = new Map(profiles.map((p) => [p.username, p]));
        const scans = await Scan.aggregate([{ $sort: { createdAt: -1 } }, { $group: { _id: '$employeeId', risk: { $first: '$risk' }, findings: { $first: '$findings' }, scannedAt: { $first: '$createdAt' } } }]);
        const scanMap = new Map(scans.map((s) => [s._id, s]));
        directory = users.map((u) => {
          const p = profileMap.get(u.username);
          const s = scanMap.get(u.username);
          return {
            username: u.username,
            fullName: p?.fullName || u.fullName || u.username,
            email: u.email || null,
            role: u.role,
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
        });
      }

      if (riskCache) riskCache.set('admin:users', directory);
      return res.json(directory.map((u) => ({ ...u, online: onlineSet.has(u.username) })));
    } catch (err) {
      console.error('Admin users list error:', err.message);
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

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

  router.get('/risk/:employeeId/history', allow('admin'), async (req, res) => {
    try {
      const employeeId = req.params.employeeId.trim();
      if (!employeeId) return res.status(400).json({ error: 'Account identifier is required' });

      const history = await Scan.find({ employeeId })
        .sort({ createdAt: 1 })
        .limit(30)
        .select('risk findings createdAt -_id')
        .lean();

      const latestRisk = history.length > 0 ? history[history.length - 1].risk : 0;
      const prevRisk = history.length > 1 ? history[history.length - 2].risk : latestRisk;
      const delta = latestRisk - prevRisk;

      return res.json({
        employeeId,
        latestRisk,
        delta,
        spike: delta >= 10,
        history,
      });
    } catch (err) {
      console.error('Risk history error:', err.message);
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  router.get('/blast-radius/:employeeId', allow('admin'), async (req, res) => {
    try {
      const employeeId = req.params.employeeId.trim();
      if (!employeeId) return res.status(400).json({ error: 'Account identifier is required' });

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
      if (
        typeof from !== 'string' ||
        typeof to !== 'string' ||
        !NODE_ID_RE.test(from.trim()) ||
        !NODE_ID_RE.test(to.trim()) ||
        from.trim() === to.trim()
      ) {
        return res.status(400).json({ error: 'Valid non-self-loop source and target node IDs are required' });
      }

      const cleanType = ALLOWED_TYPES.has(toType) ? toType : 'shared_drive';
      const cleanRelation = ALLOWED_RELATIONS.has(relation) ? relation : 'reads_drive';
      const cleanSensitivity = Math.min(Math.max(Math.round(Number(sensitivity) || 5), 1), 10);
      const cleanRecords = Math.min(Math.max(Math.round(Number(recordsExposed) || 0), 0), 10_000_000);

      const edge = await AccessEdge.findOneAndUpdate(
        { from: from.trim(), to: to.trim() },
        {
          toType: cleanType,
          relation: cleanRelation,
          sensitivity: cleanSensitivity,
          recordsExposed: cleanRecords,
        },
        { upsert: true, returnDocument: 'after' }
      );
      return res.json(edge);
    } catch (err) {
      console.error('Graph edge error:', err.message);
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  router.post('/blast-radius/:employeeId/simulate', allow('admin'), async (req, res) => {
    try {
      const employeeId = req.params.employeeId.trim();
      if (!employeeId) return res.status(400).json({ error: 'Account identifier is required' });
      const { cutEdges } = req.body || {};
      if (!Array.isArray(cutEdges) || cutEdges.length > 20) {
        return res.status(400).json({ error: 'cutEdges array (max 20) is required' });
      }
      const cleanCuts = cutEdges
        .filter((e) => e && typeof e.from === 'string' && typeof e.to === 'string')
        .map((e) => ({ from: e.from.trim(), to: e.to.trim() }));

      const edges = await AccessEdge.find().lean();
      return res.json(simulateEdgeCuts(employeeId, edges, cleanCuts));
    } catch (err) {
      console.error('Blast simulate error:', err.message);
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  router.delete('/graph/edges', allow('admin'), async (req, res) => {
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
      if (!deleted) {
        return res.status(404).json({ error: 'Custom edge not found' });
      }
      return res.json({ deleted: true, from: deleted.from, to: deleted.to });
    } catch (err) {
      console.error('Graph edge delete error:', err.message);
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  router.get('/compliance/posture', allow('admin'), async (_req, res) => {
    try {
      const latestScans = await Scan.aggregate([
        { $sort: { createdAt: -1 } },
        { $group: { _id: '$employeeId', risk: { $first: '$risk' }, findings: { $first: '$findings' } } },
      ]);
      const tasks = Task ? await Task.find().select('status slaDueAt type').lean() : [];
      let chainIntact = true;
      if (Audit && verify && auditKey) {
        const entries = await Audit.find().sort({ seq: 1 }).lean();
        chainIntact = verify(entries, auditKey) === -1;
      }
      return res.json(computeCompliancePosture({ latestScans, tasks, chainIntact }));
    } catch (err) {
      console.error('Compliance posture error:', err.message);
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  return router;
}

module.exports = { createRiskRouter };
