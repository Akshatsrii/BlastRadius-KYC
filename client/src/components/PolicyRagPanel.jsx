const PRESET_QUERIES = [
  'Aadhaar masked vault email prohibition',
  'Exposed password rotation before deletion',
  'Rescan verified vs reopened pending',
  'API token secret key rotation',
  'DPDP passport KYC safeguards',
];

export default function PolicyRagPanel({ query, setQuery, matches, loading, onSearch }) {
  return (
    <section>
      <form
        className="rag-form"
        onSubmit={(e) => {
          e.preventDefault();
          onSearch(query);
        }}
      >
        <input
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Ask banking KYC retention policy (e.g. Aadhaar vault, password rotation, API keys)..."
        />
        <button type="submit" disabled={loading}>Search Policy</button>
      </form>

      <div className="presets">
        {PRESET_QUERIES.map((q) => (
          <button key={q} type="button" className="secondary" onClick={() => onSearch(q)}>
            {q}
          </button>
        ))}
      </div>

      <div className="rag-results">
        {matches.map((m) => (
          <article key={m.id} className="policy-card">
            <div className="policy-head">
              <strong><code>[{m.id}]</code> {m.title}</strong>
              <span className="muted">
                Hybrid {m.score} (BM25 {m.bm25} • Cosine {m.cosine}{m.rrf !== undefined ? ` • RRF ${m.rrf}` : ''})
              </span>
            </div>
            <p>{m.content}</p>
          </article>
        ))}
      </div>
    </section>
  );
}
