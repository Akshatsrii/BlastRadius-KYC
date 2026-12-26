require('dotenv').config();
const fs = require('fs');
const path = require('path');
const { createDirectPool } = require('./pgPool');

async function runMigrations({
  connectionString = process.env.DATABASE_URL_UNPOOLED || process.env.DATABASE_URL,
  migrationsDir = path.join(__dirname, 'migrations'),
} = {}) {
  const pool = createDirectPool(connectionString);
  try {
    const files = fs
      .readdirSync(migrationsDir)
      .filter((f) => f.endsWith('.sql'))
      .sort();

    // Bootstrap schema_migrations first outside transaction check
    await pool.query(`
      CREATE TABLE IF NOT EXISTS schema_migrations (
        version TEXT PRIMARY KEY,
        applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
    `);

    const applied = [];
    for (const file of files) {
      const existing = await pool.query(
        'SELECT 1 FROM schema_migrations WHERE version = $1',
        [file]
      );
      if (existing.rowCount > 0) continue;

      const sql = fs.readFileSync(path.join(migrationsDir, file), 'utf8');
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        await client.query(sql);
        await client.query('INSERT INTO schema_migrations (version) VALUES ($1)', [file]);
        await client.query('COMMIT');
        applied.push(file);
      } catch (err) {
        await client.query('ROLLBACK');
        throw err;
      } finally {
        client.release();
      }
    }
    return { applied, total: files.length };
  } finally {
    await pool.end();
  }
}

if (require.main === module) {
  runMigrations()
    .then(({ applied, total }) => {
      console.log(`Neon migrations complete (${applied.length} newly applied, ${total} total).`);
      process.exit(0);
    })
    .catch((err) => {
      console.error('Migration failed:', err.message);
      process.exit(1);
    });
}

module.exports = { runMigrations };
