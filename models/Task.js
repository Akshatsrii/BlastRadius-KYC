const mongoose = require('mongoose');

const taskSchema = new mongoose.Schema(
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
);

taskSchema.index({ status: 1, createdAt: -1 });
taskSchema.index({ employeeId: 1, type: 1, status: 1 });

module.exports = mongoose.model('Task', taskSchema);
