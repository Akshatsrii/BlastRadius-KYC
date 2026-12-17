const test = require('node:test');
const assert = require('node:assert');
const { LruCache } = require('./cache');

test('LRU evicts least recently used entry when capacity is full', () => {
  const cache = new LruCache({ maxEntries: 2, ttlMs: 10_000 });
  cache.set('a', 1);
  cache.set('b', 2);
  // Touch 'a' so 'b' becomes LRU
  assert.strictEqual(cache.get('a'), 1);
  cache.set('c', 3);

  assert.strictEqual(cache.get('a'), 1);
  assert.strictEqual(cache.get('b'), undefined);
  assert.strictEqual(cache.get('c'), 3);
});

test('LRU expires entries after TTL and invalidates by prefix', async () => {
  const cache = new LruCache({ maxEntries: 5, ttlMs: 25 });
  cache.set('risk:all', [{ _id: 'emp-1', risk: 7 }]);
  cache.set('other:1', 'keep');
  assert.ok(cache.get('risk:all'));

  cache.invalidatePrefix('risk:');
  assert.strictEqual(cache.get('risk:all'), undefined);
  assert.strictEqual(cache.get('other:1'), 'keep');

  await new Promise((r) => setTimeout(r, 40));
  assert.strictEqual(cache.get('other:1'), undefined);
});
