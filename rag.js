const fs = require('fs');
const path = require('path');

const STOPWORDS = new Set([
  'a', 'an', 'and', 'are', 'as', 'at', 'be', 'by', 'for', 'from', 'has', 'have',
  'in', 'into', 'is', 'it', 'its', 'must', 'not', 'of', 'on', 'or', 'only',
  'should', 'such', 'than', 'that', 'the', 'their', 'then', 'this', 'to', 'use',
  'via', 'was', 'when', 'where', 'which', 'with',
]);

const SYNONYMS = {
  aadhar: 'aadhaar',
  uidai: 'aadhaar',
  uid: 'aadhaar',
  apikey: 'api',
  secret: 'credential',
  token: 'credential',
  pwd: 'password',
  passwd: 'password',
  credit: 'card',
  debit: 'card',
  pcidss: 'card',
  upi: 'payment',
  dpdp: 'safeguard',
  rbi: 'kyc',
};

function tokenize(text) {
  return String(text || '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, ' ')
    .trim()
    .split(/\s+/)
    .filter((t) => t.length > 1 && !STOPWORDS.has(t))
    .map((t) => {
      const normalized = t.replace(/(ing|ed|es|s)$/, (m) => (t.length > 4 ? '' : m));
      return SYNONYMS[normalized] || SYNONYMS[t] || normalized;
    });
}

function expandQueryTokens(qTokens) {
  const expanded = [...qTokens];
  for (const tok of qTokens) {
    if (SYNONYMS[tok] && !expanded.includes(SYNONYMS[tok])) {
      expanded.push(SYNONYMS[tok]);
    }
  }
  return expanded;
}

function loadPolicyChunks(policyPath = path.join(__dirname, 'policies', 'kyc-retention.md')) {
  const raw = fs.readFileSync(policyPath, 'utf8');
  const sections = raw.split(/\n(?=##\s+\[POL-)/g).slice(1);
  return sections.map((section) => {
    const [headerLine, ...bodyLines] = section.trim().split('\n');
    const match = headerLine.match(/^##\s+\[(POL-\d+)\]\s+(.+)$/);
    const id = match ? match[1] : 'POL-00';
    const title = match ? match[2].trim() : headerLine.replace(/^##\s+/, '').trim();
    const content = bodyLines.join(' ').replace(/\s+/g, ' ').trim();
    return {
      id,
      title,
      content,
      tokens: tokenize(`${id} ${title} ${content}`),
    };
  });
}

/**
 * Hybrid BM25 + TF-IDF Cosine Policy Retriever (in-memory inverted index).
 */
class PolicyRag {
  constructor(chunks = loadPolicyChunks()) {
    this.chunks = chunks;
    this.N = chunks.length || 1;
    this.avgDocLen =
      chunks.reduce((sum, c) => sum + c.tokens.length, 0) / this.N || 1;

    this.df = new Map();
    this.tfList = chunks.map((chunk) => {
      const tf = new Map();
      for (const tok of chunk.tokens) {
        tf.set(tok, (tf.get(tok) || 0) + 1);
      }
      for (const tok of tf.keys()) {
        this.df.set(tok, (this.df.get(tok) || 0) + 1);
      }
      return tf;
    });

    // Precompute normalized TF-IDF vectors for fast O(q) cosine scoring
    this.tfidfNorms = this.tfList.map((tf) => {
      let sqSum = 0;
      for (const [tok, freq] of tf.entries()) {
        const idf = Math.log((this.N + 1) / ((this.df.get(tok) || 0) + 1)) + 1;
        const w = (1 + Math.log(freq)) * idf;
        sqSum += w * w;
      }
      return Math.sqrt(sqSum) || 1;
    });
  }

  retrieve(query, topK = 3) {
    const qTokens = expandQueryTokens(tokenize(query));
    if (qTokens.length === 0 || this.chunks.length === 0) return [];

    const qTf = new Map();
    for (const tok of qTokens) qTf.set(tok, (qTf.get(tok) || 0) + 1);

    let qNormSq = 0;
    const qWeights = new Map();
    for (const [tok, freq] of qTf.entries()) {
      const idf = Math.log((this.N + 1) / ((this.df.get(tok) || 0) + 1)) + 1;
      const w = (1 + Math.log(freq)) * idf;
      qWeights.set(tok, w);
      qNormSq += w * w;
    }
    const qNorm = Math.sqrt(qNormSq) || 1;

    const k1 = 1.5;
    const b = 0.75;

    const rawScores = this.chunks.map((chunk, idx) => {
      const tf = this.tfList[idx];
      const docLen = chunk.tokens.length || 1;
      let bm25 = 0;
      let dot = 0;

      for (const [tok, qW] of qWeights.entries()) {
        const freq = tf.get(tok) || 0;
        if (freq === 0) continue;

        // BM25 term score
        const df = this.df.get(tok) || 0;
        const bm25Idf = Math.log((this.N - df + 0.5) / (df + 0.5) + 1);
        bm25 +=
          bm25Idf * ((freq * (k1 + 1)) / (freq + k1 * (1 - b + (b * docLen) / this.avgDocLen)));

        // TF-IDF cosine dot product
        const idf = Math.log((this.N + 1) / (df + 1)) + 1;
        const dW = (1 + Math.log(freq)) * idf;
        dot += qW * dW;
      }

      const cosine = dot / (qNorm * this.tfidfNorms[idx]);
      return { idx, bm25, cosine };
    });

    const maxBm25 = Math.max(...rawScores.map((r) => r.bm25), 1e-9);
    const maxCos = Math.max(...rawScores.map((r) => r.cosine), 1e-9);

    // Compute Reciprocal Rank Fusion (RRF, k=60) ranks across BM25 and Cosine lists
    const bm25Order = [...rawScores].sort((a, b2) => b2.bm25 - a.bm25);
    const cosOrder = [...rawScores].sort((a, b2) => b2.cosine - a.cosine);
    const bm25Rank = new Map(bm25Order.map((r, i) => [r.idx, i + 1]));
    const cosRank = new Map(cosOrder.map((r, i) => [r.idx, i + 1]));
    const rrfK = 60;
    const maxRrf = 2 / (rrfK + 1);

    return rawScores
      .map(({ idx, bm25, cosine }) => {
        const rrfRaw = 1 / (rrfK + bm25Rank.get(idx)) + 1 / (rrfK + cosRank.get(idx));
        const rrfNorm = rrfRaw / maxRrf;
        const blended = 0.55 * (bm25 / maxBm25) + 0.30 * (cosine / maxCos) + 0.15 * rrfNorm;
        const chunk = this.chunks[idx];
        return {
          id: chunk.id,
          title: chunk.title,
          score: Number(blended.toFixed(3)),
          bm25: Number(bm25.toFixed(3)),
          cosine: Number(cosine.toFixed(3)),
          rrf: Number(rrfNorm.toFixed(3)),
          content: chunk.content,
        };
      })
      .filter((r) => r.bm25 > 0 || r.cosine > 0)
      .sort((a, b2) => b2.score - a.score)
      .slice(0, topK);
  }
}

module.exports = { PolicyRag, loadPolicyChunks, tokenize };
