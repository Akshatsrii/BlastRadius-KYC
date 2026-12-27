const mongoose = require('mongoose');

module.exports = mongoose.model(
  'UserProfile',
  new mongoose.Schema(
    {
      username: { type: String, required: true, unique: true },
      fullName: { type: String, required: true },
      accountLast4: String,
      ifscMasked: String,
      panMasked: String,
      aadhaarMasked: String,
      phoneMasked: String,
      accountVerified: { type: Boolean, default: false },
      kycStatus: { type: String, enum: ['pending', 'partial', 'verified', 'flagged'], default: 'pending' },
      kycDetailsEnc: String,
      blindHashes: { type: mongoose.Schema.Types.Mixed, default: {} },
    },
    { timestamps: true }
  )
);
