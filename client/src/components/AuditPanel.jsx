import { useState } from 'react';
import { apiUrl } from '../api';

export default function AuditPanel({ token, auditVerify, auditProof, auditLogs, auditAlerts, loading, onRefresh }) {
  const [copiedRoot, setCopiedRoot] = useState(false);

  async function handleExportCsv() {
    const res = await fetch(apiUrl('/audit/export?format=csv'), {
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

  async function handleCopyMerkle() {
    if (!auditProof?.merkleRoot || !navigator.clipboard) return;
    await navigator.clipboard.writeText(auditProof.merkleRoot);
    setCopiedRoot(true);
    setTimeout(() => setCopiedRoot(false), 1500);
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

      {auditProof && (
        <div className="result-box" style={{ marginBottom: 14 }}>
          <div className="draft-head">
            <span>
              <b>Merkle Ledger Anchor:</b>{' '}
              <code>{auditProof.merkleRoot}</code>
            </span>
            <button type="button" className="secondary" onClick={handleCopyMerkle}>
              {copiedRoot ? 'Copied Root' : 'Copy Merkle Root'}
            </button>
          </div>
          <div className="muted" style={{ marginTop: 6, marginBottom: 0 }}>
            Head Seq <code>#{auditProof.headSeq}</code> • Chain{' '}
            <code>{auditProof.chainIntact ? 'INTACT' : 'BROKEN'}</code> • Anchored{' '}
            {new Date(auditProof.anchoredAt).toLocaleString()}
          </div>
        </div>
      )}

      {(auditAlerts?.alerts || []).length > 0 && (
        <div className="result-box" role="status" style={{ marginBottom: 14 }}>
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
