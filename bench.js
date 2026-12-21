// Synthetic benchmark for scanner throughput and LRU cache speedup
const { scan } = require('./scanner');
const { LruCache } = require('./cache');

const samples = [
  'Customer PAN ABCDE1234F verified in branch',
  'Verify UID 2987-6543-2101 before onboarding',
  'Temporary password: Test@2026 for portal',
  'Meeting scheduled at 10 AM tomorrow with compliance team',
  'Order number 298765432101 dispatched via courier',
];

const N = 5000;
const t0 = process.hrtime.bigint();
let totalFindings = 0;
for (let i = 0; i < N; i += 1) {
  totalFindings += scan([samples[i % samples.length]]).length;
}
const elapsedMs = Number(process.hrtime.bigint() - t0) / 1e6;
const docsPerSec = Math.round((N / elapsedMs) * 1000);

const cache = new LruCache({ maxEntries: 200, ttlMs: 30_000 });
cache.set('risk:all', [{ _id: 'emp-1', risk: 22 }]);
const c0 = process.hrtime.bigint();
for (let i = 0; i < 10_000; i += 1) {
  cache.get('risk:all');
}
const cacheMs = Number(process.hrtime.bigint() - c0) / 1e6;

console.log(
  JSON.stringify(
    {
      scanner: {
        emailsScanned: N,
        findingsDetected: totalFindings,
        elapsedMs: Number(elapsedMs.toFixed(2)),
        throughputEmailsPerSec: docsPerSec,
      },
      lruCache: {
        lookups: 10_000,
        elapsedMs: Number(cacheMs.toFixed(2)),
        avgLookupUs: Number(((cacheMs * 1000) / 10_000).toFixed(3)),
      },
    },
    null,
    2
  )
);
