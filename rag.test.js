const test = require('node:test');
const assert = require('node:assert');
const { PolicyRag } = require('./rag');

test('hybrid BM25 + TF-IDF retriever ranks Aadhaar vault policy top for Aadhaar query', () => {
  const rag = new PolicyRag();
  const matches = rag.retrieve('aadhaar masked vault email retention', 3);
  assert.ok(matches.length >= 1);
  assert.strictEqual(matches[0].id, 'POL-01');
});

test('retrieves password rotation policy before mail deletion', () => {
  const rag = new PolicyRag();
  const matches = rag.retrieve('rotate exposed password credential', 2);
  assert.strictEqual(matches[0].id, 'POL-03');
});

test('retrieves human-in-the-loop rescan verification policy', () => {
  const rag = new PolicyRag();
  const matches = rag.retrieve('rescan verified pending approval', 2);
  assert.strictEqual(matches[0].id, 'POL-04');
});
