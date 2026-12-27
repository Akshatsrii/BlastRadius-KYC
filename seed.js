// Use: node seed.js <username> <password> <admin|user|scanner>
require('dotenv').config();
const mongoose = require('mongoose');
const argon2 = require('argon2');
const DefaultUser = require('./models/User');
const { createPgPool } = require('./db/pgPool');
const { createPgModels } = require('./db/pgRepositories');
const { runMigrations } = require('./db/migrate');

(async () => {
  const [username, password, role] = process.argv.slice(2);
  if (!username || !password || password.length < 12) {
    throw new Error('Password must be at least 12 characters');
  }
  if (!['admin', 'user', 'scanner'].includes(role)) {
    throw new Error('Role must be admin, user, or scanner');
  }

  const passwordHash = await argon2.hash(password);

  if (process.env.DATABASE_URL) {
    await runMigrations({
      connectionString: process.env.DATABASE_URL_UNPOOLED || process.env.DATABASE_URL,
    });
    const pool = createPgPool(process.env.DATABASE_URL);
    try {
      const { User } = createPgModels(pool);
      const existing = await User.findOne({ username });
      if (existing) {
        await User.updateOne({ username }, { passwordHash, failedLogins: 0, $unset: { lockedUntil: 1 } });
        console.log(`Neon user updated: ${username} (${role})`);
      } else {
        await User.create({ username, role, passwordHash });
        console.log(`Neon user ban gaya: ${username} (${role})`);
      }
    } finally {
      await pool.end();
    }
    return;
  }

  await mongoose.connect(process.env.MONGO_URI || 'mongodb://127.0.0.1:27017/blastradius');
  try {
    await DefaultUser.create({ username, role, passwordHash });
    console.log(`User ban gaya: ${username} (${role})`);
  } finally {
    await mongoose.disconnect();
  }
})();
