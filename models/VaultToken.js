const mongoose = require('mongoose');

const vaultTokenSchema = new mongoose.Schema(
  {
    employeeId: { type: String, required: true, index: true },
    type: { type: String, required: true },
    blindHash: { type: String, required: true },
    metaEnc: { type: String, required: true }, // AES-256-GCM encrypted non-PII metadata
  },
  { timestamps: true }
);

vaultTokenSchema.index({ employeeId: 1, blindHash: 1 }, { unique: true });

module.exports = mongoose.model('VaultToken', vaultTokenSchema);
