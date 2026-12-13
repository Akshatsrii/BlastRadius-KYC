const express = require('express');
const { scan } = require('./scanner');

const app = express();
app.use(express.json());

app.post('/scan', (req, res) => {
  const { mails } = req.body || {};
  if (!Array.isArray(mails) || !mails.every((m) => typeof m === 'string')) {
    return res.status(400).json({ error: 'mails: string array chahiye' });
  }

  const findings = scan(mails); // only masked metadata & weight, never raw PII
  res.json({
    risk: findings.reduce((sum, f) => sum + f.weight, 0),
    findings,
  });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`http://localhost:${PORT}`));
