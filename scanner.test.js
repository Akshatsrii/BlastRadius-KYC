const test = require('node:test');
const assert = require('node:assert');
const { scan } = require('./scanner');

const types = (text) => scan([text]).map((f) => f.type);

test('PAN pakadta hai', () => assert.deepStrictEqual(types('PAN ABCDE1234F'), ['PAN']));
test('order number ko Aadhaar nahi maanta', () => assert.deepStrictEqual(types('Order 123456789012'), []));
test('same PAN ek hi baar ginta hai', () => assert.strictEqual(scan(['ABCDE1234F', 'ABCDE1234F']).length, 1));
test('pwd wala password pakadta hai', () => assert.deepStrictEqual(types('pwd - abc123'), ['PASSWORD']));
