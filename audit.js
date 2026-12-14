const crypto = require('crypto');
const Audit = require('./models/Audit');

const sign = (e, key) =>
  crypto
    .createHmac('sha256', key)
    .update(JSON.stringify([e.seq, e.prev, e.username, e.action, e.status, e.at]))
    .digest('hex');

let queue = Promise.resolve();

async function write(entry, key) {
  for (let attempt = 0; attempt < 5; attempt += 1) {
    const last = await Audit.findOne().sort({ seq: -1 });
    const e = {
      ...entry,
      seq: (last?.seq || 0) + 1,
      prev: last?.hash || '',
      at: new Date().toISOString(),
    };
    try {
      return await Audit.create({ ...e, hash: sign(e, key) });
    } catch (err) {
      if (err.code !== 11000) throw err; // 11000 = duplicate seq race, retry with newer last
    }
  }
  throw new Error('5 koshish ke baad bhi entry nahi likhi');
}

function record(entry, key) {
  queue = queue
    .then(() => write(entry, key))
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

module.exports = { record, verify };
