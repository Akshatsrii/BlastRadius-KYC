const test = require('node:test');
const assert = require('node:assert');
const { scan } = require('./scanner');

const types = (text) => scan([text]).map((f) => f.type);

test('PAN pakadta hai', () => assert.deepStrictEqual(types('PAN ABCDE1234F'), ['PAN']));
test('order number ko Aadhaar nahi maanta', () => assert.deepStrictEqual(types('Order 123456789012'), []));
test('same PAN ek hi baar ginta hai', () => assert.strictEqual(scan(['ABCDE1234F', 'ABCDE1234F']).length, 1));
test('pwd wala password pakadta hai', () => assert.deepStrictEqual(types('pwd - abc123'), ['PASSWORD']));
test('dot wala Aadhaar aur space ya dash wala PAN pakadta hai', () => {
  assert.deepStrictEqual(types('2987.6543.2101'), ['AADHAAR']);
  assert.deepStrictEqual(types('ABCDE 1234 F'), ['PAN']);
  assert.deepStrictEqual(types('ABCDE-1234-F'), ['PAN']);
  assert.deepStrictEqual(types('March 2026 A'), []);
  assert.deepStrictEqual(types('Order-2026-A'), []);
});
test('bina colon ke password pakadta hai par count ya bus pass nahi', () => {
  assert.deepStrictEqual(types('password Welcome@2026'), ['PASSWORD']);
  assert.deepStrictEqual(types('wrong password 2 times'), []);
  assert.deepStrictEqual(types('boarding pass 4B seat'), []);
  assert.deepStrictEqual(types('bus pass 2026 valid till May'), []);
  assert.deepStrictEqual(types('pass hai Office#99'), ['PASSWORD']);
});
test('high-entropy API secrets pakadta hai aur low-entropy placeholders skip karta hai', () => {
  assert.deepStrictEqual(types('leaked key sk-ant-api03-x9K2mPqR8vL4nW7zQ1'), ['API_SECRET']);
  assert.deepStrictEqual(types('api_key=x9K2mPqR8vL4nW7zQ1'), ['API_SECRET']);
  assert.deepStrictEqual(types('api_key=xxxxxxxxxxxxxxxxxxxx'), []);
});
test('Luhn-validated payment card, IFSC, aur Indian phone pakadta hai', () => {
  assert.deepStrictEqual(types('Card 4532-0151-1283-0366'), ['CARD']);
  assert.deepStrictEqual(types('Invalid card 4532-0151-1283-0367'), []);
  assert.deepStrictEqual(types('IFSC SBIN0001234'), ['IFSC']);
  assert.deepStrictEqual(types('Call +91 9876543210'), ['PHONE']);
  assert.deepStrictEqual(types('Order 9876543210'), []);
});
test('UPI ID aur context-guarded Indian Passport pakadta hai', () => {
  assert.deepStrictEqual(types('Pay to rahul.sharma@okaxis'), ['UPI_ID']);
  assert.deepStrictEqual(types('Contact loan@bank.com'), []);
  assert.deepStrictEqual(types('Passport A1234567 verified'), ['PASSPORT']);
  assert.deepStrictEqual(types('Booking ref A1234567'), []);
});
test('zero-PII provenance location metadata aur context-guarded BANK_ACCOUNT deta hai', () => {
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
