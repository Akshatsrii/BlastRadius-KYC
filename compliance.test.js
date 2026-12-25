const test = require('node:test');
const assert = require('node:assert');
const { computeCompliancePosture } = require('./compliance');

test('computeCompliancePosture returns 100 Grade A when clean and chain intact', () => {
  const out = computeCompliancePosture({
    latestScans: [{ _id: 'emp-clean', risk: 0, findings: [] }],
    tasks: [{ status: 'verified' }],
    chainIntact: true,
  });
  assert.strictEqual(out.score, 100);
  assert.strictEqual(out.grade, 'A');
  assert.ok(out.frameworks.every((f) => f.status === 'compliant'));
});

test('computeCompliancePosture penalizes critical exposures, overdue SLAs, and broken chain', () => {
  const out = computeCompliancePosture({
    latestScans: [
      { _id: 'emp-1', risk: 25, findings: [{ type: 'AADHAAR', weight: 10 }, { type: 'PASSWORD', weight: 15 }] },
    ],
    tasks: [{ status: 'pending', slaDueAt: new Date(Date.now() - 3600_000).toISOString() }],
    chainIntact: false,
  });
  assert.ok(out.score < 50);
  assert.strictEqual(out.overdueTasks, 1);
  assert.ok(out.violations.some((v) => v.controlId === 'DPDP-SEC-8(5)'));
  assert.ok(out.violations.some((v) => v.controlId === 'CERTIN-CRED-03'));
});
