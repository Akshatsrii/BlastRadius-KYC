const express = require('express');

const OBJECT_ID_RE = /^(?:[a-f\d]{24}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/i;
const VALID_STATUSES = new Set(['pending', 'approved', 'verified', 'rejected']);

function createTasksRouter({ allow, Task, rag, draft, expensiveLimiter }) {
  const router = express.Router();
  const applyExpensiveLimit = expensiveLimiter ? [expensiveLimiter] : [];

  router.get('/tasks', allow('admin'), async (req, res) => {
    try {
      const requested = String(req.query.status || 'pending').trim().toLowerCase();
      const filter =
        requested === 'all'
          ? {}
          : { status: VALID_STATUSES.has(requested) ? requested : 'pending' };
      const list = await Task.find(filter).sort({ createdAt: -1 }).lean();
      return res.json(list);
    } catch (err) {
      console.error('Tasks fetch error:', err.message);
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  router.post('/tasks/:id/approve', allow('admin'), async (req, res) => {
    try {
      if (!OBJECT_ID_RE.test(req.params.id)) {
        return res.status(400).json({ error: 'Invalid task identifier' });
      }
      const task = await Task.findOneAndUpdate(
        { _id: req.params.id, status: 'pending' },
        { status: 'approved', approvedBy: req.user.username },
        { returnDocument: 'after' }
      );
      if (!task) {
        return res.status(404).json({ error: 'Pending task not found' });
      }
      return res.json(task);
    } catch (err) {
      console.error('Task approve error:', err.message);
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  // 4-Eyes (Dual-Control) co-approval: requires a distinct second admin
  router.post('/tasks/:id/co-approve', allow('admin'), async (req, res) => {
    try {
      if (!OBJECT_ID_RE.test(req.params.id)) {
        return res.status(400).json({ error: 'Invalid task identifier' });
      }
      const existing = await Task.findById(req.params.id);
      if (!existing || existing.status !== 'approved') {
        return res.status(404).json({ error: 'Approved task not found' });
      }
      if (existing.approvedBy && existing.approvedBy === req.user.username) {
        return res.status(409).json({ error: '4-eyes policy: second approver must be a different admin' });
      }
      existing.secondApprovedBy = req.user.username;
      await existing.save();
      return res.json(existing);
    } catch (err) {
      console.error('Task co-approve error:', err.message);
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  router.post('/tasks/:id/reject', allow('admin'), async (req, res) => {
    try {
      if (!OBJECT_ID_RE.test(req.params.id)) {
        return res.status(400).json({ error: 'Invalid task identifier' });
      }
      const reason = String(req.body?.reason || 'Marked as false positive / risk accepted').slice(0, 240);
      const task = await Task.findOneAndUpdate(
        { _id: req.params.id, status: { $in: ['pending', 'approved'] } },
        { status: 'rejected', rejectionReason: reason, approvedBy: req.user.username },
        { returnDocument: 'after' }
      );
      if (!task) {
        return res.status(404).json({ error: 'Active task not found' });
      }
      return res.json(task);
    } catch (err) {
      console.error('Task reject error:', err.message);
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  router.post('/tasks/:id/draft', allow('admin'), ...applyExpensiveLimit, async (req, res) => {
    try {
      if (!OBJECT_ID_RE.test(req.params.id)) {
        return res.status(400).json({ error: 'Invalid task identifier' });
      }
      const task = await Task.findById(req.params.id);
      if (!task) {
        return res.status(404).json({ error: 'Task not found' });
      }
      const citations = rag.retrieve(`${task.type} ${task.action}`, 2);
      const text = await draft([{ type: task.type }], undefined, citations);
      return res.json({ draft: text, citations });
    } catch (err) {
      if (err.status === 503) {
        return res.status(503).json({ error: err.message });
      }
      console.error('Draft error:', err.message);
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  return router;
}

module.exports = { createTasksRouter };
