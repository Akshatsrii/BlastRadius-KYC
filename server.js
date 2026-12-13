require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const { scan } = require('./scanner');
const Scan = require('./models/Scan');

const app = express();
app.use(express.json());

app.post('/scan', async (req, res) => {
  try {
    const { employeeId, mails } = req.body || {};

    if (typeof employeeId !== 'string' || !employeeId.trim()) {
      return res.status(400).json({ error: 'employeeId chahiye' });
    }
    if (!Array.isArray(mails) || !mails.every((m) => typeof m === 'string')) {
      return res.status(400).json({ error: 'mails: string array chahiye' });
    }

    const findings = scan(mails);
    const risk = findings.reduce((sum, f) => sum + f.weight, 0);

    // Persist only finding types and weights — never raw PII or mail text
    await Scan.create({
      employeeId: employeeId.trim(),
      risk,
      findings: findings.map(({ type, weight }) => ({ type, weight })),
    });

    return res.json({ risk, findings });
  } catch (err) {
    console.error('Scan error:', err.message);
    return res.status(500).json({ error: 'Internal server error' });
  }
});

// Latest risk score per employee, highest risk first
app.get('/risk', async (_req, res) => {
  try {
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

    return res.json(list);
  } catch (err) {
    console.error('Risk fetch error:', err.message);
    return res.status(500).json({ error: 'Internal server error' });
  }
});

const PORT = Number(process.env.PORT) || 3000;
const MONGO_URI = process.env.MONGO_URI || 'mongodb://127.0.0.1:27017/blastradius';

mongoose
  .connect(MONGO_URI)
  .then(() => {
    app.listen(PORT, '127.0.0.1', () => console.log(`Server ready on http://127.0.0.1:${PORT}`));
  })
  .catch((err) => {
    console.error('MongoDB connection failed:', err.message);
    process.exit(1);
  });
