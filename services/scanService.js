const fixes = require('../fixes');

function createScanService({ Scan, Task, riskCache }) {
  async function persistFindings(employeeId, findings) {
    const risk = findings.reduce((s, f) => s + f.weight, 0);
    await Scan.create({ employeeId, risk, findings });

    const present = [...new Set(findings.map((f) => f.type))];

    await Task.updateMany(
      { employeeId, status: 'approved', type: { $nin: present } },
      { status: 'verified' }
    );
    await Task.updateMany(
      { employeeId, status: 'approved', type: { $in: present } },
      { status: 'pending', $unset: { approvedBy: 1 } }
    );

    const fixList = fixes(findings);
    if (fixList.length > 0) {
      const now = Date.now();
      await Task.bulkWrite(
        fixList.map((fix) => ({
          updateOne: {
            filter: { employeeId, type: fix.type, status: 'pending' },
            update: {
              $setOnInsert: {
                action: fix.action,
                severity: fix.severity || 'high',
                dualControlRequired: Boolean(fix.dualControlRequired),
                slaDueAt: new Date(now + (fix.slaHours || 24) * 3600_000),
              },
            },
            upsert: true,
          },
        }))
      );
    }

    riskCache.invalidatePrefix('risk:');
    return { risk, findings };
  }

  return { persistFindings };
}

module.exports = { createScanService };
