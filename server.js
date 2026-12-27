require('dotenv').config();
const mongoose = require('mongoose');
const createApp = require('./app');
const { createPgPool } = require('./db/pgPool');
const { createPgModels } = require('./db/pgRepositories');
const { runMigrations } = require('./db/migrate');

const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || (process.env.RENDER ? '0.0.0.0' : '127.0.0.1');
const DATABASE_URL = process.env.DATABASE_URL;
const MONGO_URI = process.env.MONGO_URI || 'mongodb://127.0.0.1:27017/blastradius';

let server;
let pgPool;
let activeApp;

async function shutdown(signal) {
  console.log(`${signal} received, shutting down gracefully...`);
  if (server) {
    await new Promise((resolve) => server.close(resolve));
  }
  if (activeApp?.locals?.closeStores) {
    await activeApp.locals.closeStores();
  }
  if (pgPool) {
    await pgPool.end();
  } else {
    await mongoose.disconnect();
  }
  process.exit(0);
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));

(async () => {
  if (DATABASE_URL) {
    await runMigrations({
      connectionString: process.env.DATABASE_URL_UNPOOLED || DATABASE_URL,
    });
    pgPool = createPgPool(DATABASE_URL);
    await pgPool.query('SELECT 1');
    const models = createPgModels(pgPool);
    const app = createApp(process.env.JWT_SECRET, process.env.AUDIT_KEY, {
      models,
      databaseMode: 'neon-postgres',
    });
    activeApp = app;
    server = app.listen(PORT, HOST, () =>
      console.log(`Server ready on ${HOST}:${PORT} (Neon Lakebase Postgres)`)
    );
    return;
  }

  await mongoose.connect(MONGO_URI);
  const app = createApp(process.env.JWT_SECRET, process.env.AUDIT_KEY, {
    databaseMode: 'mongodb',
  });
  activeApp = app;
  server = app.listen(PORT, HOST, () =>
    console.log(`Server ready on ${HOST}:${PORT} (MongoDB)`)
  );
})().catch((err) => {
  console.error('Database startup failed:', err.message);
  process.exit(1);
});
