const crypto = require('crypto');
const Audit = require('./models/Audit');

const sign = (e, key) =>
  crypto
    .createHmac('sha256', key)
    .update(JSON.stringify([e.seq, e.prev, e.username, e.action, e.status, e.at]))
    .digest('hex');

let queue = Promise.resolve();

async function write(entry, key, AuditModel = Audit) {
  for (let attempt = 0; attempt < 5; attempt += 1) {
    const last = await AuditModel.findOne().sort({ seq: -1 });
    const e = {
      ...entry,
      seq: (last?.seq || 0) + 1,
      prev: last?.hash || '',
      at: new Date().toISOString(),
    };
    try {
      return await AuditModel.create({ ...e, hash: sign(e, key) });
    } catch (err) {
      if (err.code !== 11000) throw err; // 11000 = duplicate seq race, retry with newer last
    }
  }
  throw new Error('Failed to write audit entry after 5 retries');
}

function record(entry, key, AuditModel = Audit) {
  queue = queue
    .then(() => write(entry, key, AuditModel))
    .catch((err) => console.error('audit fail:', err.message));
  return queue;
}

// Returns index of first tampered/broken entry, or -1 if the full chain is valid
function verify(entries, key) {
  return entries.findIndex(
    (e, i) =>
      e.seq !== i + 1 ||
      e.prev !== (i ? entries[i - 1].hash : '') ||
      e.hash !== sign(e, key)
  );
}

function sha256Hex(val) {
  return crypto.createHash('sha256').update(String(val)).digest('hex');
}

/**
 * Computes a deterministic SHA-256 binary Merkle root over audit entry hashes
 * so external compliance anchors detect tail truncation as well as mid-log edits.
 */
function computeMerkleRoot(entries = []) {
  if (!entries.length) return sha256Hex('EMPTY_AUDIT_LEDGER');
  let level = entries.map((e) => String(e.hash || ''));
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = level[i + 1] || left;
      next.push(sha256Hex(`${left}:${right}`));
    }
    level = next;
  }
  return level[0];
}

function buildAuditProof(entries, key) {
  const firstBadIndex = verify(entries, key);
  const head = entries[entries.length - 1] || null;
  return {
    entries: entries.length,
    firstBadIndex,
    chainIntact: firstBadIndex === -1,
    headSeq: head ? head.seq : 0,
    headHash: head ? head.hash : '',
    merkleRoot: computeMerkleRoot(entries),
    anchoredAt: new Date().toISOString(),
  };
}

module.exports = { record, verify, computeMerkleRoot, buildAuditProof };
