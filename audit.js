const crypto = require('crypto');
const Audit = require('./models/Audit');

const sign = (e, key) =>
  crypto
    .createHmac('sha256', key)
    .update(JSON.stringify([e.prev, e.username, e.action, e.status, e.at]))
    .digest('hex');

let queue = Promise.resolve(); // single-process serialization for prev-hash linking

function record(entry, key) {
  queue = queue
    .then(async () => {
      const last = await Audit.findOne().sort({ _id: -1 });
      const e = { ...entry, at: new Date().toISOString(), prev: last ? last.hash : '' };
      await Audit.create({ ...e, hash: sign(e, key) });
    })
    .catch((err) => console.error('audit fail:', err.message));
  return queue;
}

// Returns index of first tampered/broken entry, or -1 if the full chain is valid
function verify(entries, key) {
  return entries.findIndex(
    (e, i) => e.prev !== (i ? entries[i - 1].hash : '') || e.hash !== sign(e, key)
  );
}

module.exports = { record, verify };
