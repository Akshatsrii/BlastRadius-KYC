const test = require('node:test');
const assert = require('node:assert');
const { MetricsCollector } = require('./metrics');
const { shannonEntropy } = require('./entropy');

test('MetricsCollector ring buffer wraps and computes p50/p95/p99', () => {
  const m = new MetricsCollector({ windowSize: 5 });
  for (let i = 1; i <= 7; i += 1) {
    m.record('GET /risk', i === 7 ? 500 : 200, i * 10);
  }
  const snap = m.snapshot({ cacheStats: { hits: 4, misses: 1 }, queueStats: { running: 1, queued: 0 } });
  assert.strictEqual(snap.requests.total, 7);
  assert.strictEqual(snap.requests.serverErrors, 1);
  // Ring buffer kept last 5 samples: [30, 40, 50, 60, 70]
  assert.strictEqual(snap.latencyMs.sampleSize, 5);
  assert.strictEqual(snap.latencyMs.p50, 50);
  assert.strictEqual(snap.latencyMs.p95, 70);

  const prom = m.toPrometheus({ cacheStats: { hits: 4, misses: 1 } });
  assert.ok(prom.includes('blastradius_requests_total 7'));
  assert.ok(prom.includes('blastradius_cache_hits_total 4'));
});

test('shannonEntropy distinguishes uniform placeholders from random tokens', () => {
  assert.strictEqual(shannonEntropy(''), 0);
  assert.strictEqual(shannonEntropy('aaaaaaaaaa'), 0);
  assert.ok(shannonEntropy('x9K2mPqR8vL4nW7zQ1aB') > 4.0);
});
