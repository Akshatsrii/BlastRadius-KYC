const express = require('express');

const OBJECT_ID_RE = /^[a-f\d]{24}$/i;

function createTasksRouter({ allow, Task, rag, draft, expensiveLimiter }) {
  const router = express.Router();
  const applyExpensiveLimit = expensiveLimiter ? [expensiveLimiter] : [];

  router.get('/tasks', allow('admin'), async (_req, res) => {
    try {
      const list = await Task.find({ status: 'pending' }).sort({ createdAt: -1 }).lean();
      return res.json(list);
    } catch (err) {
      console.error('Tasks fetch error:', err.message);
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  router.post('/tasks/:id/approve', allow('admin'), async (req, res) => {
    try {
      if (!OBJECT_ID_RE.test(req.params.id)) {
        return res.status(400).json({ error: 'galat id' });
      }
      const task = await Task.findOneAndUpdate(
        { _id: req.params.id, status: 'pending' },
        { status: 'approved', approvedBy: req.user.username },
        { returnDocument: 'after' }
      );
      if (!task) {
        return res.status(404).json({ error: 'pending task nahi mila' });
      }
      return res.json(task);
    } catch (err) {
      console.error('Task approve error:', err.message);
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  router.post('/tasks/:id/draft', allow('admin'), ...applyExpensiveLimit, async (req, res) => {
    try {
      if (!OBJECT_ID_RE.test(req.params.id)) {
        return res.status(400).json({ error: 'galat id' });
      }
      const task = await Task.findById(req.params.id);
      if (!task) {
        return res.status(404).json({ error: 'task nahi mila' });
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
