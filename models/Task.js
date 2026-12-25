const mongoose = require('mongoose');

const taskSchema = new mongoose.Schema(
  {
    employeeId: { type: String, required: true, index: true },
    type: { type: String, required: true },
    action: { type: String, required: true },
    severity: {
      type: String,
      enum: ['critical', 'high', 'medium'],
      default: 'high',
    },
    dualControlRequired: { type: Boolean, default: false },
    slaDueAt: Date,
    status: {
      type: String,
      enum: ['pending', 'approved', 'verified', 'rejected'],
      default: 'pending',
    },
    approvedBy: String,
    secondApprovedBy: String,
    rejectionReason: String,
  },
  { timestamps: true }
);

taskSchema.index({ status: 1, createdAt: -1 });
taskSchema.index({ employeeId: 1, type: 1, status: 1 });

module.exports = mongoose.model('Task', taskSchema);
