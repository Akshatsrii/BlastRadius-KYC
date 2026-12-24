export default function TelemetryPanel({ metrics, health }) {
  if (!metrics) return <p className="empty">Metrics loading...</p>;

  const cacheTotal = (metrics.cache?.hits || 0) + (metrics.cache?.misses || 0);
  const hitRate = cacheTotal > 0 ? Math.round((metrics.cache.hits / cacheTotal) * 100) : 0;

  return (
    <section>
      <div className="kpi-grid">
        <div className="kpi">
          <span className="kpi-label">Total Requests</span>
          <strong className="kpi-value">{metrics.requests?.total ?? 0}</strong>
        </div>
        <div className="kpi">
          <span className="kpi-label">Latency p50 / p95</span>
          <strong className="kpi-value">
            {metrics.latencyMs?.p50 ?? 0} / {metrics.latencyMs?.p95 ?? 0} ms
          </strong>
        </div>
        <div className="kpi">
          <span className="kpi-label">Latency p99</span>
          <strong className="kpi-value">{metrics.latencyMs?.p99 ?? 0} ms</strong>
        </div>
        <div className="kpi">
          <span className="kpi-label">LRU Cache Hit Rate</span>
          <strong className="kpi-value ok">{hitRate}% ({metrics.cache?.hits ?? 0} hits)</strong>
        </div>
      </div>

      {health?.circuits && (
        <div className="blast-card">
          <h3>Microservices Circuit Breakers</h3>
          <div className="blast-kpis">
            {Object.values(health.circuits).map((c) => (
              <span key={c.name} className={`pill ${c.state === 'OPEN' ? 'danger' : ''}`}>
                <code>{c.name}</code>: <b>{c.state}</b> (failures {c.failures})
              </span>
            ))}
          </div>
        </div>
      )}

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Route</th>
              <th>Requests</th>
              <th>4xx / 5xx Responses</th>
            </tr>
          </thead>
          <tbody>
            {Object.entries(metrics.requests?.routes || {}).map(([route, stats]) => (
              <tr key={route}>
                <td><code>{route}</code></td>
                <td>{stats.count}</td>
                <td>{stats.errors}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
