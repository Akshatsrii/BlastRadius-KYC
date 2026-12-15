const mongoose = require('mongoose');

module.exports = mongoose.model(
  'Task',
  new mongoose.Schema(
    {
      employeeId: { type: String, required: true, index: true },
      type: { type: String, required: true },
      action: { type: String, required: true },
      status: {
        type: String,
        enum: ['pending', 'approved', 'verified'],
        default: 'pending',
      },
      approvedBy: String,
    },
    { timestamps: true }
  )
);
