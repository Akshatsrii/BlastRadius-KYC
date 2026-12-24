const mongoose = require('mongoose');

module.exports = mongoose.model(
  'User',
  new mongoose.Schema({
    username: { type: String, required: true, unique: true },
    passwordHash: { type: String, required: true },
    role: { type: String, enum: ['admin', 'scanner'], required: true },
    mfaEnabled: { type: Boolean, default: false },
    mfaSecretEnc: String,
    failedLogins: { type: Number, default: 0 },
    lockedUntil: Date,
  })
);
