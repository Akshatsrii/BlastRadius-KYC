const { scan } = require('./scanner');

const digits = (n) =>
  Array.from({ length: n }, () => Math.floor(Math.random() * 10)).join('');

const aadhaar = () => {
  const base = '2' + digits(10);
  for (let i = 0; i < 10; i += 1) {
    if (scan([base + i]).some((f) => f.type === 'AADHAAR')) return base + i;
  }
  return base + '0';
};

// [text, expectedTypes]
const cases = [
  () => [`Aadhaar: ${aadhaar()}`, ['AADHAAR']],
  () => [`aadhaar ${aadhaar().replace(/(\d{4})(?=\d)/g, '$1-')}`, ['AADHAAR']],
  () => [`PAN ABCDE${digits(4)}F`, ['PAN']],
  () => [`pan abcde${digits(4)}f`, ['PAN']],
  () => [`password: Test@${digits(3)}`, ['PASSWORD']],
  () => [`pass hai Test@${digits(3)}`, ['PASSWORD']],
  () => [`Password - reset link bhej diya`, []],
  () => [`Order number ${digits(12)}`, []],
  () => [`Meeting ${digits(2)} baje hai`, []],
];

const stats = {};
for (let run = 0; run < 100; run += 1) {
  for (const make of cases) {
    const [text, expected] = make();
    const got = scan([text]).map((f) => f.type);
    for (const type of new Set([...expected, ...got])) {
      const s = (stats[type] ||= { tp: 0, fp: 0, fn: 0 });
      if (expected.includes(type) && got.includes(type)) s.tp += 1;
      else if (got.includes(type)) s.fp += 1;
      else s.fn += 1;
    }
  }
}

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
