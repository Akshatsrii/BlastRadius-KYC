const mongoose = require('mongoose');

const scanSchema = new mongoose.Schema(
  {
    employeeId: { type: String, required: true, index: true },
    risk: Number,
    findings: [
      {
        _id: false,
        type: { type: String },
        weight: Number,
        severity: String,
        mailIndex: Number,
        line: Number,
      },
    ],
  },
  { timestamps: true }
);

// Supports index-backed GET /risk aggregation ($sort createdAt desc per employeeId)
scanSchema.index({ employeeId: 1, createdAt: -1 });

module.exports = mongoose.model('Scan', scanSchema);
