const mongoose = require('mongoose');

module.exports = mongoose.model(
  'Scan',
  new mongoose.Schema(
    {
      employeeId: { type: String, required: true, index: true },
      risk: Number,
      findings: [{ _id: false, type: { type: String }, weight: Number }],
    },
    { timestamps: true }
  )
);
