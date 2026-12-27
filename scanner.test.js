const test = require('node:test');
const assert = require('node:assert');
const { scan } = require('./scanner');

const types = (text) => scan([text]).map((f) => f.type);

test('detects valid PAN format', () => assert.deepStrictEqual(types('PAN ABCDE1234F'), ['PAN']));
test('does not mistake 12-digit order number for Aadhaar', () => assert.deepStrictEqual(types('Order 123456789012'), []));
test('deduplicates repeated PAN values', () => assert.strictEqual(scan(['ABCDE1234F', 'ABCDE1234F']).length, 1));
test('detects pwd-prefixed password', () => assert.deepStrictEqual(types('pwd - abc123'), ['PASSWORD']));
test('detects dot-separated Aadhaar and space or dash PAN formats', () => {
  assert.deepStrictEqual(types('2987.6543.2101'), ['AADHAAR']);
  assert.deepStrictEqual(types('ABCDE 1234 F'), ['PAN']);
  assert.deepStrictEqual(types('ABCDE-1234-F'), ['PAN']);
  assert.deepStrictEqual(types('March 2026 A'), []);
  assert.deepStrictEqual(types('Order-2026-A'), []);
});
test('detects password without colon while ignoring bus/boarding pass phrases', () => {
  assert.deepStrictEqual(types('password Welcome@2026'), ['PASSWORD']);
  assert.deepStrictEqual(types('wrong password 2 times'), []);
  assert.deepStrictEqual(types('boarding pass 4B seat'), []);
  assert.deepStrictEqual(types('bus pass 2026 valid till May'), []);
  assert.deepStrictEqual(types('pass hai Office#99'), ['PASSWORD']);
});
test('detects high-entropy API secrets while skipping placeholders', () => {
  assert.deepStrictEqual(types('leaked key sk-ant-api03-x9K2mPqR8vL4nW7zQ1'), ['API_SECRET']);
  assert.deepStrictEqual(types('api_key=x9K2mPqR8vL4nW7zQ1'), ['API_SECRET']);
  assert.deepStrictEqual(types('api_key=xxxxxxxxxxxxxxxxxxxx'), []);
});
test('detects Luhn payment cards, IFSC codes, and Indian phone numbers', () => {
  assert.deepStrictEqual(types('Card 4532-0151-1283-0366'), ['CARD']);
  assert.deepStrictEqual(types('Invalid card 4532-0151-1283-0367'), []);
  assert.deepStrictEqual(types('IFSC SBIN0001234'), ['IFSC']);
  assert.deepStrictEqual(types('Call +91 9876543210'), ['PHONE']);
  assert.deepStrictEqual(types('Order 9876543210'), []);
});
test('detects UPI handles and context-guarded Indian passports', () => {
  assert.deepStrictEqual(types('Pay to rahul.sharma@okaxis'), ['UPI_ID']);
  assert.deepStrictEqual(types('Contact loan@bank.com'), []);
  assert.deepStrictEqual(types('Passport A1234567 verified'), ['PASSPORT']);
  assert.deepStrictEqual(types('Booking ref A1234567'), []);
});
test('includes zero-PII location metadata and context-guarded bank accounts', () => {
  const results = scan(['Hello team', 'Line 1\nA/C No: 304591827364\nPAN ABCDE1234F']);
  assert.strictEqual(results.length, 2);
  const bank = results.find((r) => r.type === 'BANK_ACCOUNT');
  const pan = results.find((r) => r.type === 'PAN');
  assert.strictEqual(bank.mailIndex, 1);
  assert.strictEqual(bank.line, 2);
  assert.strictEqual(bank.severity, 'medium');
  assert.strictEqual(pan.mailIndex, 1);
  assert.strictEqual(pan.line, 3);
  assert.strictEqual(pan.severity, 'high');
  assert.deepStrictEqual(types('Order 304591827364'), []);
});
