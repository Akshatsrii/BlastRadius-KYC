/**
 * Shannon entropy calculator for detecting high-randomness leaked API keys & tokens.
 */
function shannonEntropy(str) {
  if (!str || str.length === 0) return 0;
  const counts = new Map();
  for (const ch of str) {
    counts.set(ch, (counts.get(ch) || 0) + 1);
  }
  let entropy = 0;
  const len = str.length;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

module.exports = { shannonEntropy };
