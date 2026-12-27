const { createClient } = require('redis');
const { LruCache } = require('./cache');

/**
 * Dual-mode store backed by Redis when REDIS_URL is configured and
 * resilient O(1) LruCache fallback for local/test execution.
 */
function createRedisBackedStores({
  redisUrl = process.env.REDIS_URL || '',
  riskTtlSec = 30,
} = {}) {
  const localRisk = new LruCache({ maxEntries: 250, ttlMs: riskTtlSec * 1000 });
  const localRevoked = new LruCache({ maxEntries: 4000, ttlMs: 60 * 60 * 1000 });
  const localOtps = new LruCache({ maxEntries: 2000, ttlMs: 5 * 60 * 1000 });
  const localPresence = new LruCache({ maxEntries: 2000, ttlMs: 90 * 1000 });

  let client = null;
  let connected = false;

  if (redisUrl) {
    client = createClient({
      url: redisUrl,
      socket: {
        reconnectStrategy: (retries) => Math.min(retries * 200, 5000),
      },
    });
    client.on('ready', () => {
      connected = true;
    });
    client.on('end', () => {
      connected = false;
    });
    client.on('error', (err) => {
      connected = false;
      console.error('Redis error:', err.message);
    });
    client.connect().catch((err) => {
      connected = false;
      console.error('Redis connect deferred to memory fallback:', err.message);
    });
  }

  async function safeRedis(fn) {
    if (!client || !connected) return undefined;
    try {
      return await fn(client);
    } catch (err) {
      console.error('Redis command fallback:', err.message);
      return undefined;
    }
  }

  const riskCache = {
    get(key) {
      return localRisk.get(key);
    },
    async getAsync(key) {
      const remote = await safeRedis((c) => c.get(`br:${key}`));
      if (remote) {
        try {
          const parsed = JSON.parse(remote);
          localRisk.set(key, parsed);
          return parsed;
        } catch {
          return undefined;
        }
      }
      return localRisk.get(key);
    },
    set(key, value, ttlMs = riskTtlSec * 1000) {
      localRisk.set(key, value, ttlMs);
      const sec = Math.max(1, Math.ceil(ttlMs / 1000));
      safeRedis((c) => c.setEx(`br:${key}`, sec, JSON.stringify(value)));
      return value;
    },
    del(key) {
      localRisk.del(key);
      safeRedis((c) => c.del(`br:${key}`));
    },
    invalidatePrefix(prefix) {
      localRisk.invalidatePrefix(prefix);
      safeRedis(async (c) => {
        const keys = [];
        for await (const k of c.scanIterator({ MATCH: `br:${prefix}*`, COUNT: 50 })) {
          keys.push(k);
        }
        if (keys.length > 0) await c.del(keys);
      });
    },
    stats() {
      return {
        ...localRisk.stats(),
        backend: connected ? 'redis' : 'memory-lru',
        redisConfigured: Boolean(redisUrl),
        redisConnected: connected,
      };
    },
  };

  const revokedTokens = {
    get(key) {
      return localRevoked.get(key);
    },
    async syncFromRedis(key) {
      const val = await safeRedis((c) => c.get(`br:rev:${key}`));
      if (val !== null && val !== undefined) {
        const parsed = val === '1' ? true : Number(val) || true;
        localRevoked.set(key, parsed);
        return parsed;
      }
      return localRevoked.get(key);
    },
    set(key, value, ttlMs = 60 * 60 * 1000) {
      localRevoked.set(key, value, ttlMs);
      const sec = Math.max(1, Math.ceil(ttlMs / 1000));
      safeRedis((c) => c.setEx(`br:rev:${key}`, sec, value === true ? '1' : String(value)));
      return value;
    },
  };

  const otpStore = {
    async set(key, payload, ttlSec = 300) {
      localOtps.set(key, payload, ttlSec * 1000);
      await safeRedis((c) => c.setEx(`br:otp:${key}`, ttlSec, JSON.stringify(payload)));
    },
    async get(key) {
      const remote = await safeRedis((c) => c.get(`br:otp:${key}`));
      if (remote) {
        try {
          return JSON.parse(remote);
        } catch {
          return localOtps.get(key);
        }
      }
      return localOtps.get(key);
    },
    async del(key) {
      localOtps.del(key);
      await safeRedis((c) => c.del(`br:otp:${key}`));
    },
  };

  const presenceStore = {
    async touch(username, meta = {}) {
      if (!username) return;
      const entry = { username, lastSeenAt: new Date().toISOString(), ...meta };
      localPresence.set(username, entry, 90_000);
      await safeRedis((c) => c.setEx(`br:online:${username}`, 90, JSON.stringify(entry)));
    },
    async listOnline() {
      const remoteKeys = await safeRedis(async (c) => {
        const found = [];
        for await (const k of c.scanIterator({ MATCH: 'br:online:*', COUNT: 100 })) {
          found.push(String(k).replace(/^br:online:/, ''));
        }
        return found;
      });
      if (Array.isArray(remoteKeys)) return new Set(remoteKeys);

      const online = new Set();
      const now = Date.now();
      for (const [k, entry] of [...localPresence.store.entries()]) {
        if (entry && now <= entry.expiresAt) online.add(k);
        else localPresence.store.delete(k);
      }
      return online;
    },
  };

  async function close() {
    if (client && connected) {
      await client.quit().catch(() => {});
    }
  }

  return { riskCache, revokedTokens, otpStore, presenceStore, close };
}

module.exports = { createRedisBackedStores };
