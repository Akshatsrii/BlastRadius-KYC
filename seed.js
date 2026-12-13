// Use: node seed.js <username> <password> <admin|scanner>
require('dotenv').config();
const mongoose = require('mongoose');
const argon2 = require('argon2');
const User = require('./models/User');

(async () => {
  const [username, password, role] = process.argv.slice(2);
  if (!username || !password || password.length < 12) {
    throw new Error('password kam se kam 12 characters');
  }
  if (!['admin', 'scanner'].includes(role)) {
    throw new Error('role admin ya scanner hona chahiye');
  }

  await mongoose.connect(process.env.MONGO_URI || 'mongodb://127.0.0.1:27017/blastradius');
  try {
    await User.create({
      username,
      role,
      passwordHash: await argon2.hash(password),
    });
    console.log(`User ban gaya: ${username} (${role})`);
  } finally {
    await mongoose.disconnect();
  }
})();
