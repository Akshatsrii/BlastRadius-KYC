const test = require('node:test');
const assert = require('node:assert');
const { normalizeNeonUrl, buildPoolConfig } = require('./db/pgPool');
const { createPgModels } = require('./db/pgRepositories');

test('normalizeNeonUrl upgrades sslmode=require to verify-full', () => {
  const out = normalizeNeonUrl('postgresql://u:p@ep-x-pooler.us-east-2.aws.neon.tech/neondb?sslmode=require');
  assert.ok(out.includes('sslmode=verify-full'));
  const cfg = buildPoolConfig(out, { max: 5 });
  assert.strictEqual(cfg.max, 5);
});

test('createPgModels translates repository queries and duplicate error 23505 cleanly', async () => {
  const queries = [];
  const fakePool = {
    async query(sql, params = []) {
      queries.push({ sql, params });
      if (sql.includes('INSERT INTO audits')) {
        const err = new Error('duplicate seq');
        err.code = '23505';
        throw err;
      }
      if (sql.includes('FROM scans')) {
        return {
          rows: [
            { _id: 'e1', risk: 7, findings: [{ type: 'PAN', weight: 7 }], scannedAt: '2026-12-27T00:00:00Z' },
            { _id: 'e2', risk: 15, findings: [{ type: 'PASSWORD', weight: 15 }], scannedAt: '2026-12-27T00:00:00Z' },
          ],
        };
      }
      if (sql.includes('UPDATE tasks')) {
        return { rowCount: 1, rows: [] };
      }
      return { rows: [], rowCount: 0 };
    },
    async connect() {
      return {
        query: async (sql, params = []) => {
          queries.push({ sql, params });
          return { rows: [], rowCount: 0 };
        },
        release() {},
      };
    },
  };

  const models = createPgModels(fakePool);

  const ranked = await models.Scan.aggregate([]);
  assert.deepStrictEqual(
    ranked.map((r) => r._id),
    ['e2', 'e1']
  );

  await assert.rejects(
    models.Audit.create({ seq: 1, username: 'a', action: 'GET /risk', status: 200, at: 't', prev: '', hash: 'h' }),
    (err) => err.code === 11000
  );

  await models.Task.bulkWrite([
    {
      updateOne: {
        filter: { employeeId: 'e1', type: 'PAN', status: 'pending' },
        update: { $setOnInsert: { action: 'Mask PAN', severity: 'high', dualControlRequired: false } },
        upsert: true,
      },
    },
  ]);
  assert.ok(queries.some((q) => q.sql.includes('ON CONFLICT (employee_id, type)')));

  await models.Task.updateMany({ employeeId: 'e1', status: 'approved', type: { $nin: [] } }, { status: 'verified' });
  assert.ok(queries.some((q) => q.sql.includes('UPDATE tasks SET')));
});
