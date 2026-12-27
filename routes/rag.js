const express = require('express');

function createRagRouter({ allow, rag }) {
  const router = express.Router();

  router.post('/rag/query', allow('admin', 'user', 'scanner'), (req, res) => {
    const { query, topK } = req.body || {};
    if (typeof query !== 'string' || !query.trim()) {
      return res.status(400).json({ error: 'Query text is required' });
    }
    const k = Math.min(Math.max(Number(topK) || 3, 1), 8);
    const matches = rag.retrieve(query.trim(), k);
    return res.json({ query: query.trim(), matches });
  });

  return router;
}

module.exports = { createRagRouter };
