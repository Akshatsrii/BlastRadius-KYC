export default function AuditPanel({ token, auditVerify, auditLogs, auditAlerts, loading, onRefresh }) {
  async function handleExportCsv() {
    const res = await fetch('/audit/export?format=csv', {
      headers: { Authorization: `Bearer ${token}` },
    });
    if (!res.ok) return;
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'blastradius-audit.csv';
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <section>
      <div className="toolbar">
        <button type="button" onClick={onRefresh} disabled={loading}>
          Re-Verify HMAC Chain
        </button>
        <button type="button" className="secondary" onClick={handleExportCsv} disabled={loading}>
          Export CSV
        </button>
        {auditVerify && (
          <span className="muted">
            Checked <b>{auditVerify.entries}</b> chained entries •{' '}
            <code>firstBadIndex: {auditVerify.firstBadIndex}</code>
          </span>
        )}
      </div>

      {(auditAlerts?.alerts || []).length > 0 && (
        <div className="result-box" role="status">
          <b>Security Alerts ({auditAlerts.alerts.length}):</b>
          <ul className="paths-list">
            {auditAlerts.alerts.map((al) => (
              <li key={al.code}>
                <span>
                  <span className="pill danger">{al.severity}</span> <code>{al.code}</code>
                </span>
                <span className="muted">{al.detail}</span>
              </li>
            ))}
          </ul>
        </div>
      )}

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Seq</th>
              <th>User</th>
              <th>Action</th>
              <th>Status</th>
              <th>HMAC Hash</th>
              <th>Timestamp</th>
            </tr>
          </thead>
          <tbody>
            {auditLogs.map((l) => (
              <tr key={l.seq}>
                <td>#{l.seq}</td>
                <td><code>{l.username}</code></td>
                <td><code>{l.action}</code></td>
                <td>{l.status}</td>
                <td><code>{String(l.hash || '').slice(0, 14)}…</code></td>
                <td>{new Date(l.at).toLocaleString()}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
