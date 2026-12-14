const mongoose = require('mongoose');

module.exports = mongoose.model(
  'Audit',
  new mongoose.Schema({
    seq: { type: Number, unique: true },
    username: String,
    action: String,
    status: Number,
    at: String,
    prev: String,
    hash: String,
  })
);
