import { useState } from 'react';

export default function TasksPanel({ tasks, draftResult, loading, onApprove, onDraft }) {
  const [copied, setCopied] = useState(false);

  async function handleCopy() {
    if (!draftResult?.draft || !navigator.clipboard) return;
    await navigator.clipboard.writeText(draftResult.draft);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  }

  return (
    <section>
      <p className="subtitle">
        Approval authorizes remediation — re-scan moves tasks to <code>verified</code> (or reopens as <code>pending</code> if PII persists).
      </p>
      {tasks.length === 0 ? (
        <p className="empty">Koi pending fix task nahi hai.</p>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Employee</th>
                <th>Type</th>
                <th>Suggested fix</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {tasks.map((t) => (
                <tr key={t._id}>
                  <td><code>{t.employeeId}</code></td>
                  <td><span className="pill">{t.type}</span></td>
                  <td>{t.action}</td>
                  <td>
                    <div className="actions">
                      <button type="button" disabled={loading} onClick={() => onApprove(t._id)}>
                        Approve
                      </button>
                      <button
                        type="button"
                        className="secondary"
                        disabled={loading}
                        onClick={() => onDraft(t._id)}
                      >
                        Draft + RAG
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {draftResult && (
        <div className="draft-box">
          <div className="draft-head">
            <strong>Reminder Draft (admin review before sending):</strong>
            <button type="button" className="secondary" onClick={handleCopy}>
              {copied ? 'Copied' : 'Copy Draft'}
            </button>
          </div>
          <p>{draftResult.draft}</p>
          {(draftResult.citations || []).length > 0 && (
            <div className="citations">
              <b>Grounded Policy Citations:</b>
              {draftResult.citations.map((c) => (
                <div key={c.id} className="cite-item">
                  <code>[{c.id}]</code> {c.title} (score {c.score})
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </section>
  );
}
