const mongoose = require('mongoose');

module.exports = mongoose.model(
  'UserProfile',
  new mongoose.Schema(
    {
      username: { type: String, required: true, unique: true },
      fullName: { type: String, required: true },
      accountLast4: String,
      ifscMasked: String,
      bankName: String,
      branchName: String,
      bankingVerified: { type: Boolean, default: false },
      pennyDropRef: String,
      nameMatchScore: Number,
      panMasked: String,
      aadhaarMasked: String,
      phoneMasked: String,
      accountVerified: { type: Boolean, default: false },
      digilockerVerified: { type: Boolean, default: false },
      digilockerName: String,
      digilockerDocs: { type: [mongoose.Schema.Types.Mixed], default: [] },
      digilockerVerifiedAt: Date,
      kycStatus: { type: String, enum: ['pending', 'partial', 'verified', 'flagged'], default: 'pending' },
      kycDetailsEnc: String,
      blindHashes: { type: mongoose.Schema.Types.Mixed, default: {} },
    },
    { timestamps: true }
  )
);
