const { Pool } = require('pg');

function normalizeNeonUrl(connectionString) {
  if (!connectionString) {
    throw new Error('DATABASE_URL is required to connect to Neon Postgres');
  }
  // Upgrade sslmode=require to verify-full to silence pg-connection-string v9 warning & enforce strict TLS
  return connectionString.replace(/sslmode=require\b/i, 'sslmode=verify-full');
}

function buildPoolConfig(connectionString, { max = 10 } = {}) {
  const normalized = normalizeNeonUrl(connectionString);
  return {
    connectionString: normalized,
    max,
    idleTimeoutMillis: 30_000,
    connectionTimeoutMillis: 15_000,
  };
}

/**
 * Pooled Neon connection (DATABASE_URL with -pooler) for Express/microservice traffic.
 */
function createPgPool(connectionString = process.env.DATABASE_URL) {
  return new Pool(buildPoolConfig(connectionString, { max: 10 }));
}

/**
 * Direct unpooled Neon connection (DATABASE_URL_UNPOOLED) for DDL migrations & schema admin.
 */
function createDirectPool(
  connectionString = process.env.DATABASE_URL_UNPOOLED || process.env.DATABASE_URL
) {
  return new Pool(buildPoolConfig(connectionString, { max: 2 }));
}

module.exports = { createPgPool, createDirectPool, buildPoolConfig, normalizeNeonUrl };
