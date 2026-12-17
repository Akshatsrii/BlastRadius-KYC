const mongoose = require('mongoose');

const accessEdgeSchema = new mongoose.Schema(
  {
    from: { type: String, required: true, index: true },
    to: { type: String, required: true, index: true },
    relation: {
      type: String,
      enum: ['owns_mailbox', 'reads_drive', 'exports_report', 'accesses_vault'],
      required: true,
    },
    toType: {
      type: String,
      enum: ['employee', 'mailbox', 'shared_drive', 'kyc_vault', 'crm_export'],
      default: 'shared_drive',
    },
    sensitivity: { type: Number, min: 1, max: 10, default: 5 },
    recordsExposed: { type: Number, min: 0, default: 0 },
  },
  { timestamps: true }
);

accessEdgeSchema.index({ from: 1, to: 1 }, { unique: true });

module.exports = mongoose.model('AccessEdge', accessEdgeSchema);
