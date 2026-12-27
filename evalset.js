// Use: node evalset.js evalset.json
// Format: [{ "text": "...", "expected": ["PAN"], "note": "who wrote it" }]
const fs = require('fs');
const { scan } = require('./scanner');

const cases = JSON.parse(fs.readFileSync(process.argv[2] || 'evalset.json', 'utf8'));
const stats = {};
const misses = [];

for (const { text, expected } of cases) {
  const got = scan([text]).map((f) => f.type);
  for (const type of new Set([...expected, ...got])) {
    const s = (stats[type] ||= { tp: 0, fp: 0, fn: 0 });
    if (expected.includes(type) && got.includes(type)) s.tp += 1;
    else if (got.includes(type)) {
      s.fp += 1;
      misses.push(['FALSE_POSITIVE', type, text]);
    } else {
      s.fn += 1;
      misses.push(['MISS', type, text]);
    }
  }
}

console.log(`Cases: ${cases.length}`);
console.table(
  Object.fromEntries(
    Object.entries(stats).map(([type, { tp, fp, fn }]) => [
      type,
      {
        precision: (tp / (tp + fp || 1)).toFixed(2),
        recall: (tp / (tp + fn || 1)).toFixed(2),
      },
    ])
  )
);
misses.forEach((m) => console.log(...m));
